// The sign-in portal over a stub of the engine's portal API: choosing an
// app, an actor type, a role and a person; a role alone; a new user; the
// recent sign-ins; acting as someone with the caller's own credentials.
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { Portal, type PortalChoice, type PortalPage } from "../src";

const page: PortalPage = {
  mode: "test",
  tenant: "default",
  tenants: ["default", "demo"],
  apps: [
    {
      name: "Office", title: "Fareline Office", roles: ["admin"],
      actors: [
        { type: "Organization.Employee", title: "Employee", signInAs: "Auth.User", configurable: true },
        { type: "Auth.User", title: "User", signInAs: "Auth.User", new: true },
      ],
    },
    {
      name: "Rider", title: "Fareline",
      actors: [
        { type: "Riders.Rider", title: "Rider", signInAs: "Auth.User" },
        { type: "Auth.User", title: "User", signInAs: "Auth.User", new: true },
      ],
    },
  ],
  roles: [{ type: "Organization.Employee", roles: [{ id: "r-disp", name: "Dispatcher" }, { id: "r-cash", name: "Cashier" }] }],
};

const people: Record<string, { id: string; label: string; detail?: string; roles?: string[] }[]> = {
  "Riders.Rider": [
    { id: "11111111-aaaa-0000-0000-000000000001", label: "Emma Moore", detail: "+15125550101" },
    { id: "22222222-aaaa-0000-0000-000000000002", label: "Liam Hall", detail: "+15125550102" },
  ],
  "Organization.Employee": [
    { id: "33333333-aaaa-0000-0000-000000000003", label: "Adam Lee", roles: ["Cashier", "Dispatcher"] },
    { id: "44444444-aaaa-0000-0000-000000000004", label: "Zoe Park", roles: ["Dispatcher"] },
  ],
};

let requests: { url: URL; auth?: string }[] = [];

beforeEach(() => {
  localStorage.clear();
  requests = [];
  vi.stubGlobal("fetch", vi.fn(async (input: string, init?: RequestInit) => {
    const url = new URL(input, "http://engine");
    requests.push({ url, auth: (init?.headers as Record<string, string> | undefined)?.Authorization });
    if (url.pathname === "/app/_portal") {
      const tenant = url.searchParams.get("tenant") ?? "default";
      return Response.json({ ...page, tenant });
    }
    if (url.pathname === "/app/_portal/actors") {
      const text = (url.searchParams.get("text") ?? "").toLowerCase();
      const role = url.searchParams.get("role");
      const roleName = page.roles![0].roles.find((r) => r.id === role)?.name;
      const items = (people[url.searchParams.get("type")!] ?? [])
        .filter((p) => p.label.toLowerCase().includes(text))
        .filter((p) => !roleName || p.roles?.includes(roleName));
      return Response.json({ items, next: null });
    }
    return new Response("not found", { status: 404 });
  }));
});

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

function rr(name: string) {
  return document.querySelector(`[data-rr="${name}"]`) as HTMLElement;
}

/** found waits for a place to appear. */
function found(name: string) {
  return waitFor(() => {
    const e = rr(name);
    if (!e) throw new Error("no place " + name);
    return e;
  });
}

describe("Portal", () => {
  it("signs in as a rider: the app, the actor type, the person", async () => {
    const onSignIn = vi.fn<(c: PortalChoice) => void>();
    render(<Portal onSignIn={onSignIn} />);
    fireEvent.click(await screen.findByText("Fareline"));
    // The first actor type is chosen with the app.
    expect(rr("portal:actor:Riders.Rider").getAttribute("aria-pressed")).toBe("true");
    fireEvent.click(await screen.findByText("Emma Moore"));
    expect(onSignIn).toHaveBeenCalledWith({
      app: "Rider", tenant: "default", mode: "test", roles: [], newTab: false,
      actor: { type: "Riders.Rider", signInAs: "Auth.User", id: "11111111-aaaa-0000-0000-000000000001", label: "Emma Moore" },
    });
  });

  it("filters employees by a configurable role and adds a static one", async () => {
    const onSignIn = vi.fn<(c: PortalChoice) => void>();
    render(<Portal app="Office" onSignIn={onSignIn} />);
    fireEvent.click(await screen.findByText("Cashier"));
    await waitFor(() => expect(screen.queryByText("Zoe Park")).toBeNull());
    expect(requests.some((r) => r.url.searchParams.get("role") === "r-cash")).toBe(true);
    fireEvent.click(await found("portal:role:admin"));
    fireEvent.click(await screen.findByText("Zoe Park"));
    expect(onSignIn.mock.calls[0][0]).toMatchObject({ app: "Office", roles: ["admin"], actor: { id: "44444444-aaaa-0000-0000-000000000004" } });
  });

  it("signs in with a role alone, in a new tab", async () => {
    const onSignIn = vi.fn<(c: PortalChoice) => void>();
    render(<Portal app="Office" onSignIn={onSignIn} />);
    fireEvent.click(await screen.findByText("Only a role"));
    fireEvent.click(await found("portal:role:admin"));
    fireEvent.click(await found("portal:newtab"));
    expect(onSignIn).toHaveBeenCalledWith({ app: "Office", tenant: "default", mode: "test", roles: ["admin"], newTab: true });
  });

  it("signs in as a new user of the identity type", async () => {
    const onSignIn = vi.fn<(c: PortalChoice) => void>();
    render(<Portal app="Rider" onSignIn={onSignIn} />);
    fireEvent.click(await screen.findByText("User (identity)"));
    fireEvent.click(await found("portal:new"));
    const c = onSignIn.mock.calls[0][0];
    expect(c.actor?.type).toBe("Auth.User");
    expect(c.actor?.id).toMatch(/^[0-9a-f-]{36}$/);
  });

  it("searches people and remembers the recent sign-ins", async () => {
    const onSignIn = vi.fn<(c: PortalChoice) => void>();
    const { unmount } = render(<Portal app="Rider" onSignIn={onSignIn} />);
    await screen.findByText("Emma Moore");
    fireEvent.change(rr("portal:search"), { target: { value: "liam" } });
    await waitFor(() => expect(screen.queryByText("Emma Moore")).toBeNull());
    fireEvent.click(screen.getByText("Liam Hall"));
    unmount();
    render(<Portal onSignIn={onSignIn} />);
    await screen.findByText("Recent");
    fireEvent.click((await found("portal:recent")).querySelector("button")!);
    expect(onSignIn).toHaveBeenLastCalledWith(expect.objectContaining({ app: "Rider", actor: expect.objectContaining({ label: "Liam Hall" }) }));
  });

  it("switches the tenant", async () => {
    render(<Portal onSignIn={() => {}} />);
    fireEvent.change(await found("portal:tenant"), { target: { value: "demo" } });
    await waitFor(() => expect(requests.at(-1)?.url.searchParams.get("tenant")).toBe("demo"));
  });

  it("acts as someone with the caller's own credentials: people only", async () => {
    page.mode = "actAs";
    try {
      const onSignIn = vi.fn<(c: PortalChoice) => void>();
      render(<Portal app="Office" authorization="Bearer support" onSignIn={onSignIn} />);
      fireEvent.click(await screen.findByText("Zoe Park"));
      expect(requests.every((r) => r.auth === "Bearer support")).toBe(true);
      expect(screen.queryByText("Only a role")).toBeNull();
      expect(screen.queryByText("User (identity)")).toBeNull();
      expect(rr("portal:role:admin")).toBeNull();
      expect(onSignIn.mock.calls[0][0]).toMatchObject({ mode: "actAs", roles: [], actor: { id: "44444444-aaaa-0000-0000-000000000004" } });
    } finally {
      page.mode = "test";
    }
  });

  it("signs in with an account at the identity provider, once an app is chosen", async () => {
    const onAccount = vi.fn<(app: string) => void>();
    render(<Portal onSignIn={() => {}} onAccount={onAccount} />);
    const button = (await found("portal:account")) as HTMLButtonElement;
    expect(button.disabled).toBe(true);
    fireEvent.click(await screen.findByText("Fareline"));
    fireEvent.click(button);
    expect(onAccount).toHaveBeenCalledWith("Rider");
  });

  it("starts in the tenant given", async () => {
    render(<Portal tenant="demo" onSignIn={() => {}} />);
    await screen.findByText("Fareline");
    expect(requests[0].url.searchParams.get("tenant")).toBe("demo");
  });

  it("says what went wrong", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response("the sign-in portal: the caller may not act as others", { status: 403 })));
    render(<Portal onSignIn={() => {}} />);
    expect((await found("portal:problem")).textContent).toContain("may not act as others");
  });
});
