# Module: authentication through Keycloak

[![CI](https://github.com/reasonr-lang/reasonr-auth/actions/workflows/ci.yml/badge.svg)](https://github.com/reasonr-lang/reasonr-auth/actions/workflows/ci.yml) [![coverage](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Freasonr-lang%2Freasonr-site%2Fstatus%2Freasonr-auth%2Fcoverage.json)](https://reasonr.dev/status/) [![tests](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Freasonr-lang%2Freasonr-site%2Fstatus%2Freasonr-auth%2Ftests.json)](https://reasonr.dev/status/) [![release](https://img.shields.io/github/v/tag/reasonr-lang/reasonr-auth?filter=v*&label=release)](https://github.com/reasonr-lang/reasonr-auth/tags) [![license](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE) [![Go reference](https://pkg.go.dev/badge/github.com/reasonr-lang/reasonr-auth.svg)](https://pkg.go.dev/github.com/reasonr-lang/reasonr-auth)

A ReasonR module (RFC §23.3): it is embedded into a project.

| Part | What it gives |
|---|---|
| `src/contexts/Auth` | Bounded context `Auth`: actor `User` — a Keycloak user (the id is the token's `sub`). Its profile comes from the token after each sign-in. An administrator (`authAdmin`) invites, disables, enables, signs out everywhere and deletes. The external system `Identity` does it at Keycloak |
| `src/apps/Account`, `src/apps/Accounts` | A person's own account (`app(User) Account`), and the people for an administrator (`app(authAdmin) Accounts`) |
| `identity`, `reasonr-auth serve` | The integration of `Identity` over Keycloak's Admin API (Go), and a whole service of it |
| `web` | The sign-in portal: npm `@reasonr/auth-web` |
| `keycloak`, `cmd/reasonr-auth` | The realm of a tenant from the model, the Admin API, the demo users (Go) |
| `env` | Keycloak for development and the tests (`compose.yaml`) |

Adding it to a project — the model's `reasonr.yaml`:

```yaml
requires:
  github.com/reasonr-lang/reasonr-auth: v0.7.11
```

`reasonr mod download` downloads the module into the module cache and writes `reasonr.lock`; in a local checkout the module can be substituted with a directory (`replace`).

A Keycloak user becomes an actor of the project through an ACL of a project bounded context (RFC §23.2): `actor Customer = Auth.User` — the caller `Auth.User` acts as a customer with the same identifier (example: `examples/taxi/src/contexts/Ordering/auth.acl.rr` of the compiler repository). The project keeps its own user data in its own actor, not in the module's model.

## Keycloak

Keycloak answers who a person is; the model answers what they may do (plan 0035).

- **A realm per tenant.** The realm is generated from the model and never edited by hand. It holds:
  - a client per app;
  - the model's static roles as realm roles;
  - a flat `roles` claim.

  The tenant's administrator gives the static roles in the console of their realm. The same phone in two tenants is two people.
- **The engine checks the tokens.** Authentication type `oidc` reads the tenant from the issuer and finds the keys by the issuer's discovery.
- **The engine keeps the session (BFF):**
  - it signs people in with the authorization code and PKCE, as the app's client;
  - it authenticates to Keycloak by its own key (`private_key_jwt`), with no shared secret;
  - the browser has only an encrypted httpOnly cookie;
  - the engine refreshes the tokens itself;
  - when Keycloak signs a session out, the engine stops serving it (back-channel logout).

`engine.yaml`:

```yaml
auth:
  - type: oidc
    issuer: https://sso.example.com/realms/{tenant}   # a realm per tenant; a fixed issuer for one
    actor: { type: Auth.User }                        # the caller: Auth.User with the id from sub; roles from roles
integrations:
  auth: { key_env: REASONR_INTEGRATIONS_KEY }         # the engine's key: also its key to Keycloak
ingress:
  - type: http
    ui:
      auth:
        session:
          public: https://app.example.com             # the engine as browsers see it: Keycloak redirects here
          key_env: REASONR_SESSION_KEY                # 32 bytes in base64: the cookies' encryption
```

The engine's endpoints are:
- `/auth/login?app=&tenant=&back=&hint=`;
- `/auth/callback`;
- `/auth/me`;
- `/auth/logout?back=`;
- `/auth/backchannel-logout`.

### Customers sign in by phone, on the app's screens

`reasonr-auth apply --phone Rider,Driver` gives these apps' clients:
- the identity provider `phone`: the engine's phone provider, which Keycloak authenticates to with the realm's key;
- a browser flow: an earlier session, else straight to `phone`;
- a silent first sign-in: a new phone makes a user, and a known one links to its user (the phone is the username).

The engine takes `ui.auth.session.phone`. It texts the code through Twilio Verify; in test mode it sends nothing, and the code is `000000`. The app's `SignIn` screen asks the phone, then the code (`SignInProps.phone`). The person never sees Keycloak's pages, and nothing of ours runs inside Keycloak.

### Machines

- **External systems** answer the engine with their service account's token in the tenant's realm. `apply` makes a client `system-<role>` for each `external(role)` and gives its account the role. Its secret is derived from one master secret (`REASONR_SYSTEMS_SECRET`) and the realm, so an integration service keeps one secret for every tenant (`keycloak.ClientCredentials`; `reasonr-auth serve` uses it). The engine takes such tokens as machines: `auth: oidc` with `machine: client_id`.
- **AI agents** (MCP) sign in through the public client `mcp` (`--agents`: PKCE, loopback redirects on any port), as the MCP authorization has it. The engine answers an agent without a token with 401, from `initialize` on. Its `WWW-Authenticate` names the protected resource metadata, `/.well-known/oauth-protected-resource?tenant=…`, which names the tenant's realm. The agent signs the person in on the realm's page and calls the tools with the person's roles. `TestAgents` runs the whole sign-in against Keycloak and `reasonrd`.

### The tool

```sh
go install github.com/reasonr-lang/reasonr-auth/cmd/reasonr-auth@latest
reasonr-auth realm --tenant acme --engine https://app.example.com src > realm.json   # the realm, for keycloak-config-cli
reasonr-auth realm --check realm.json src                                           # CI: did the model change the realm?
KEYCLOAK_ADMIN_PASSWORD=… reasonr-auth apply --keycloak https://sso.example.com --tenant acme --engine https://app.example.com src
KEYCLOAK_ADMIN_PASSWORD=… reasonr-auth seed --keycloak https://sso.example.com --engine http://localhost:8080 src
```

The realm is whole: imported by keycloak-config-cli or by Keycloak, it has everything `apply` gives:
- the service accounts with their roles;
- the user profile that requires nothing but the username and keeps `phone_number`.

With Keycloak in production mode, `--internal` must be an HTTPS or a local address: Keycloak refuses to call the engine's phone provider over plain HTTP elsewhere.

`seed` reads the people of the engine's sign-in portal (test mode or a demo tenant). It makes them the realm's users with the same ids and one password (`demo`), so the demo data signs in through Keycloak too. The username is:
- the phone or the email;
- otherwise the name with the start of the id.

Each static role gets a user of its name.

### Locally

Nothing in `reasonrd` or the tests starts containers: an environment is services by URL.

```sh
docker compose -f env/compose.yaml up -d                     # Keycloak at http://localhost:8180 (admin/admin), Mailpit at :8025
export KEYCLOAK_ADMIN_PASSWORD=admin
reasonr-auth apply --keycloak http://localhost:8180 --engine http://localhost:8080 \
  --internal http://host.docker.internal:8080 --smtp mailpit:1025 src
reasonr-auth serve --keycloak http://localhost:8180 --engine http://localhost:8080 --listen :8097 --test-auth &
reasonrd dev --config engine.dev.yaml --integrations Identity=http://localhost:8097 src   # auth oidc and ui.auth.session as above
reasonr-auth seed --keycloak http://localhost:8180 --engine http://localhost:8080 src
```

In test mode the sign-in portal offers both:
- signing in as anyone with the test scheme;
- "Sign in with an account", through Keycloak (Emma: her phone and `demo`).

## People's accounts

`Auth.User` is the person at the identity provider. Its id is the token's `sub`.

- **After each sign-in** the engine calls `SignedIn(profile)` with the token's name, email, phone and locale. The first sign-in registers the user (`registered`); a later one with another profile changes it (`profileChanged`).
- **An administrator** (`authAdmin`, given in the tenant's realm) works in the `Accounts` app:
  - **Invite** a person by email. The model chooses the id, Keycloak makes the account with it and sends its email (verify the email, set a password), and the link leads to the app. An email that is someone else's comes back as `InviteFailed`.
  - **Disable** and **Enable**: no sign-in, and the sessions end.
  - **Sign out everywhere**.
  - **Delete**: the account goes and the person is forgotten (`forget`). A deletion at Keycloak arrives as `Deleted` and forgets them too.

The external system `Auth.Identity` carries these requests. Tests and demos have its fake. Elsewhere it is:
- the `identity` Go package, in a project's integration service;
- or `reasonr-auth serve`, a service of its own.

**A project connects its own flows** with an ACL file in the module's context. For example `src/contexts/Auth/organization.acl.rr`:

```rr
acl Organization
  on Organization.Employee.dismissed
    [User.Id(id)].Disable()
```

### In Kubernetes

`kubectl apply -k env/k8s -n <namespace>` makes Keycloak (dev mode, data in an emptyDir) and Mailpit:
- plain Deployments and Services;
- no operator and no CRD;
- non-root, all capabilities dropped, the RuntimeDefault seccomp profile.

Inside the cluster the browsers of the web test workers, the engine and the tests reach Keycloak at `http://keycloak:8180`, so its issuer is the same for all. Each test makes its tenant's realm through the Admin API and deletes it after (0.3 s), so one Keycloak serves every worker in parallel. Production runs Keycloak's `start` on PostgreSQL with its own hostname, and the realm comes from the model either way (keycloak-config-cli or `reasonr-auth apply`).

## The sign-in portal

For development, tests, demos and support. At `/ui/`, or in an app without a session, a person chooses:
1. an app;
2. an actor type;
3. a role;
4. a person from a list, with search.

They then sign in, in this tab or in a new one, so two people can sit side by side.

- **The session** is the one a Keycloak token would give: the identity actor `Auth.User` and static roles. So the ACL paths (`actor Rider = Auth.User`) run as in production.
- **A static role** (`app(…, admin)`) is added to the session.
- **A configurable role** (plan 0029) filters the people by it.
- **An identity type** may sign in as a new user, to try registration.
- **Who may use it:**
  - in test mode (`reasonrd dev`, `--test`) and in demo tenants: anyone;
  - elsewhere: a caller with a role from `impersonation.roles`, who then acts as the person chosen.

The engine gives the data: `GET /app/_portal`, `GET /app/_portal/actors`. The runtime builds of reasonr-web (the built-in bundle and `reasonr-ui`) show the portal component:

```tsx
import { Portal } from "@reasonr/auth-web";

<App primitives={primitives} portal={Portal} />
```

A person's label is the actor's first string field (`name`). The second string field (a phone, an email) tells apart people with one name.

The whole plan, with the Keycloak story, is [plan 0035](docs/plans/0035-identity.md).

## Layout

| Directory | What is in it |
|---|---|
| `src/contexts/Auth` | Bounded context `Auth`: actor `User`, query `Me`, screen `MyAccount` |
| `src/apps/Account` | The account app |
| `web` | The sign-in portal (`@reasonr/auth-web`): `src/Portal.tsx`, tests in `test/` |
| `keycloak` | The realm generator and Keycloak's Admin API (Go); tests against a Keycloak at `REASONR_KEYCLOAK` |
| `identity` | The integration of `Auth.Identity` over the Admin API (Go); tests against `REASONR_KEYCLOAK` and its Mailpit |
| `cmd/reasonr-auth` | The tool: `realm`, `apply`, `seed`, `serve` |
| `env` | Keycloak and Mailpit for development (`compose.yaml`) and tests in Kubernetes (`k8s/`) |
| `docs/plans` | Plan 0035: identity and access |
| `reasonr.yaml` | The module: `github.com/reasonr-lang/reasonr-auth` |

## Development

```sh
make tools   # reasonr and reasonrd of the released framework into $(go env GOPATH)/bin
make check   # the portal's types and tests, formatting, reasonr check, the module's acceptance tests on reasonrd
```

A release is a tag `vX.Y.Z`: `reasonr mod download` clones the module at it.
