# Plan: identity and access — a project never implements them again

| | |
|---|---|
| **Basis** | [Roadmap](https://github.com/tycheg/reasonr-compiler/blob/main/docs/roadmap.md), items 12 and 28.1. The author's requirements of 2026-12-08:<ul><li>a sign-in portal for debugging, tests and demos: choose an app, an actor type, a role, then a concrete actor from a list; it is part of the authentication module;</li><li>the full Keycloak story in the module;</li><li>a new project, whatever its language, always implements sign-in and access again; ReasonR must be the exception;</li><li>the module is universal and delegates to Keycloak as much as it can.</li></ul>The pilot's open item D5 (phone sign-in with an SMS code) |
| **Status** | Approved 2026-12-08; [progress](0035-identity-progress.md) |
| **Branch** | `identity` |

---

## 0. Where we are

| Area | Today | Missing |
|---|---|---|
| Access in the model | Actors, roles, access lists, scopes and configurable roles (plan 0029), app access, acting as an actor (`X-Reasonr-Act-As`) with a log | — this part stays |
| Engine authentication | `jwt` (static keys or JWKS), `ApiKey`, the `Test` scheme, impersonation | Discovery from the issuer, Keycloak's role claims, back-channel logout, sessions |
| Browser sign-in | OIDC with PKCE; the access token in `sessionStorage` | Refresh: a Keycloak access token lives 5 minutes, then the app breaks. Sign-out at Keycloak. Tabs sharing a session |
| Test sign-in | A form with four text fields: actor type, a uuid, roles, tenant | Choosing from what exists. Today a person copies Emma's uuid out of a script |
| The module | `Auth.User` (id = token `sub`), `Sync(userName)` by hand, `Me`, `MyAccount`, the README's `jwt` settings | A realm, clients and roles. Keycloak in development, CI or deployment: none anywhere. Invitations, disabling and deletion reaching Keycloak. Profile data from the token. SMS |

## 1. The principle: who answers for what

**Keycloak answers "who is this".** The model answers "what may they do". The module is the glue, generated from the model.

| Responsibility | Where | How |
|---|---|---|
| Registration, sign-in, passwords and their policy, reset, email verification, MFA, passkeys, social sign-in, phone and SMS code, brute-force protection, sessions, tokens, the account console (password, devices, linked accounts), LDAP/AD federation, login and admin events, the look of the login pages | **Keycloak** | Configured, never reimplemented |
| Actors, static roles as names, app access, scopes, configurable roles and permissions, acting as someone | **The model** | As today (RFC §19, §22.6, plan 0029) |
| The realm from the model, claims → caller, user ↔ actor, the user's lifecycle both ways, the portal | **The module `reasonr-auth`** | Generated and declared, not written per project |
| OIDC/JWT checks, the browser session, the test sign-in, the portal API, the `Identity` port | **Engine and runtime** | Neutral to the provider |

The rules:

1. The module never stores a password, sends a code or draws a login form. If Keycloak can do something, the module configures Keycloak to do it.
2. The engine and the runtime know OIDC, not Keycloak. Keycloak specifics live only in the module, so another provider is another module with the same contracts (§6).
3. A static role is declared in the model and issued by Keycloak. A configurable role (plan 0029) is data in the model. Keycloak does not know about permissions.

## 2. The module's parts

```
reasonr-auth/
  src/               ReasonR: context Auth: actor User and its profile, the external system Identity, the Account app
  keycloak/          Go: the realm of a tenant from the model, the Admin API, the demo users
  integration/       Go, a package for the integration service: Identity over Keycloak's Admin API, event polling
  web/               npm @tycheg/reasonr-auth-web: the portal
  env/               the environment: compose for development, Kubernetes manifests
  cmd/reasonr-auth   the CLI: realm, realm --check, apply, seed
```

The engine needs no plugin (D8): its `oidc` authentication and its session are plain OpenID Connect.

The project adds `requires: github.com/tycheg/reasonr-auth` and one ACL line per context (`actor Rider = Auth.User`), and keeps declaring its roles and apps. With that, sign-in, registration, invitations, sign-out, deletion, roles and the portal all work.

## 3. The sign-in portal

**What the person does:**

1. Choose an **app** from the list: title, icon, base language.
2. Choose an **actor type** from those the app admits.
3. Choose a **role**.
4. Choose a **concrete actor** from the list. The list is filtered by steps 2 and 3, has text search, and shows each person's label and roles.

Opening the app happens in the same tab, or in a new tab to put two people side by side. Each tab already has its own session (`takeSession`).

### 3.1. What the steps mean

- **The app** comes from the program: `app(Auth.User, Riders.Rider) Rider`, `app(Auth.User, Organization.Employee, admin) Office`.
- **The actor type** is the app's domain actor (`Riders.Rider`), not `Auth.User`.
  - The portal knows from the ACL (`actor Rider = Auth.User`) that a rider signs in as `Auth.User` with the same id.
  - The session it makes is the identity actor plus static roles, exactly what a Keycloak token gives. So debugging goes through the same ACL paths as production.
- **A static role** (`admin`) is added to the session, as Keycloak would add it.
- **A configurable role** (an `Organization.Role` of the tenant, plan 0029) filters the list: the portal shows the employees who have it.
- **"Role only, no actor"** is a choice when the app admits a role (`admin` in Office).
- **The tenant** is a fifth selector. It is shown only when more than one tenant allows sign-in.
- **Recent sign-ins** come first. They are kept in `localStorage`, for that viewer only.

### 3.2. Where the data comes from

- `GET /auth/portal`: the apps, their actor types, the identity actor of each type, static roles, configurable roles and the tenants. The data comes from the program and the tenant's data.
- `GET /auth/portal/actors?type=&role=&text=&tenant=&after=`: a page of actors with `id`, `label` and `roles`. The list is built as follows:
  1. If the app declares a picker for the actor's id (`default(Rider.Id, EntityPicker(search: …))`), the portal uses that query, the same one the app uses.
  2. Otherwise, in test mode and in demo tenants, the engine lists the type itself.
- **The label** is the actor's first string field, as the automatic UI labels a record; the second string field is the detail (a phone, an email). Without one, the id's prefix (D7).

### 3.3. Where the portal is available and how it signs in

| Where | Who opens it | How it signs in |
|---|---|---|
| `reasonrd dev`, `reasonrd --test` | Anyone | The `Test` scheme: `actor=Auth.User:<id>, role=…` |
| A demo tenant (`demo: true`) on a production server | Anyone with the link | The same `Test` scheme, only in that tenant (as today) |
| Production, support | A caller with a role from `impersonation.roles`, signed in through Keycloak | Acting as the chosen actor (`X-Reasonr-Act-As`), which is logged. The portal API needs that role |
| `reasonrd dev --auth keycloak` (§4.10) | Anyone | Through Keycloak as a seeded demo user (`login_hint`, one demo password), or as the admin acting as someone |

One page, three ways to sign in. The portal replaces today's `TestLogin` form. The web driver still signs in with the `Test` scheme directly, which is fast. The portal has its own web tests.

### 3.4. Personas from demos (optional)

A `demo` can name who to sign in as and what to try:

```rr
demo "Austin"
  let emma = …
  persona(emma, "A rider with a saved card: book a ride downtown")
```

The portal shows these first, as **Suggested**. "How to sign in and what to check" then lives in the model, not in a chat.

## 4. The Keycloak story end to end

### 4.1. The realm is generated from the model

`reasonr-auth realm` writes the realm in the format of keycloak-config-cli (the realm representation). It contains:

- **A client per app** (D4), in the tenant's realm (§4.7): a public PKCE client, or a confidential client for the engine (D2). It gets the redirect URIs and origins from the ingress settings and its own sign-in: customers' apps go to the phone provider (§4.9), staff apps to Keycloak's page, employees only by invitation.
- **Realm roles** = the model's static roles (`role admin`, `role routing`).
- **A service-account client per external system role** (`matching`, `pbx`, `stripe` …), using client credentials. It replaces static `ApiKey`s.
- **A client for agents** (MCP): Keycloak as the authorization server that `/.well-known/oauth-protected-resource` already names, with a dynamic client registration policy.
- **Token mappers:**
  - a flat `roles` claim, so the engine needs no Keycloak paths;
  - `name`, `email`, `phone_number`, `locale`;
  - the tenant (§4.7);
  - the audience.
- **Defaults:** token lifetimes, password policy, brute-force protection, the browser flow with optional OTP or passkey for staff, and the phone provider with silent first sign-in for customers' apps (§4.9).

**Applying it:**
- In development: `--import-realm`.
- Elsewhere: keycloak-config-cli, which is idempotent, so the module writes no sync of its own.
- `reasonr-auth realm --check` in CI says that the model changed the realm: a role, an app or an external system. This works the way the API contract check does (plan 0012).

### 4.2. The engine

`auth: { type: oidc, issuer: https://sso/realms/{tenant}, actor: { type: Auth.User } }`:
- the token's issuer names the tenant (a realm per tenant);
- the keys and endpoints come from the issuer's discovery;
- the audience check, if set;
- the `roles` claim (the realm's mapper makes it flat).

It is generic OpenID Connect: nothing in the engine knows Keycloak. Also: the back-channel logout endpoint. Keycloak names the session (`sid`), and the engine stops serving it.

### 4.3. The browser session (D2)

**Decided: the engine as the backend for the front end (BFF).**
- Endpoints: `/auth/login`, `/auth/callback`, `/auth/logout`.
- An `httpOnly` cookie. The engine refreshes the tokens itself.
- CSRF protection: `SameSite` plus a header.
- The runtime holds no tokens, the WebSocket rides the cookie, and sign-out goes through Keycloak's end-session endpoint.

Mobile apps, the API and agents keep `Bearer`.

### 4.4. User ↔ actor

- `Auth.User`'s id is the token's `sub`, as today.
- **After each sign-in, the engine itself calls `Auth.User.SignedIn(profile)`**, built from the claims: name, email, phone, whether the email is verified, locale.
  - The first time, it emits `registered`. After that, `profileChanged` when something differs.
  - `Sync(userName)` by hand goes away.
- A project reacts in its own context through the ACL, for example `on Auth.User.registered` → a new `Rider` in the rider app.
- **An invitation:**
  1. The project's command (`Organization.Invitation`) calls `Auth.Identity.Invite(email or phone, app)`.
  2. Keycloak creates the user and sends its own email: set a password, verify the email.
  3. The person signs in and accepts, as `Newcomer → Employee` does today.

### 4.5. The lifecycle back to Keycloak: the external system `Auth.Identity`

The module declares it in ReasonR and implements it in `integration/` over Keycloak's Admin API:

| Command | When |
|---|---|
| `Invite` | An employee or a business member is invited |
| `Disable` / `Enable` | An employee leaves, a driver is suspended: they cannot sign in |
| `SignOutEverywhere` | A lost phone, a changed role |
| `SetRoles` | Only if static roles are given in the app, not in the Keycloak console (D3) |
| `Delete` | `forget` of the subject (§20) |

The module ships `identity.fake.rr`, so model tests and demos run without Keycloak.

### 4.6. Events from Keycloak

The integration polls Keycloak's admin and login events. Keycloak has no webhooks, and polling needs no Java (D6). It passes them to the model as the `identity` external system:
- a user deleted in Keycloak → `forget` of the subject;
- an email verified;
- optionally, sign-ins, for analytics.

So deletion works both ways: from the model and from the Keycloak console.

### 4.7. Tenants: a realm per tenant

A tenant is a company: a taxi company in the pilot. The same phone number in two tenants is **two people**. Each has their own account, their own sign-in, and their own blocking and deletion. One company must not learn about the other.

So **a realm per tenant**, with the clients of the apps inside it. In `engine.yaml` the issuer maps to the tenant.

| | A realm per tenant (decided) | One realm, Keycloak Organizations |
|---|---|---|
| One phone in two tenants | Two independent users | One user, a member of two organizations: one password and one phone, and disabling or deleting them affects both companies |
| Static roles | Realm roles, naturally per tenant | Realm roles are global: `admin` given for company A would be `admin` in company B too. Roles per organization go through organization groups, and the ones in the token per organization are recent (26.6–26.7) and still moving |
| The tenant's administrator | An administrator of their own realm (`manage-users`): sees and changes only its users. There is no other realm, nothing to move a user to | Organization permissions (FGAP v2, 26.7) give *view*/*manage* on one organization: its members, invitations, groups. User accounts and roles are governed by separate user permissions |
| Limits | Tens to hundreds of realms work. Thousands do not: startup and the admin console slow down | Thousands of organizations work |

The tenant's own SSO (a customer's Azure AD) is an identity provider in its realm.

The tenant's administrator gives static roles in the console of their realm (decided, D3). Which roles they may give is limited by fine-grained admin permissions, so they cannot give themselves realm management.

The platform's operators are in the `master` realm.

**Creating a tenant** creates its realm from the generated template, through keycloak-config-cli or the Admin API.

### 4.8. Machine callers

- **External systems:** client credentials of service-account clients (§4.1). Static `ApiKey` stays only for systems that cannot use OAuth.
- **Agents:** through Keycloak and the MCP authorization flow.

### 4.9. Customers sign in by phone without Keycloak's pages (D5)

The decisions of 2026-12-08:
- Staff see Keycloak's pages as they are.
- Customers (riders, drivers, business members) see only the app's own screens.
- Keycloak gets no extensions of ours.

**The phone code is delegated to an SMS verification service** (Twilio Verify and the like): it makes the code, sends it, checks it, limits attempts and fights SMS fraud. The integration service already talks to such providers (the `sms` external system).

How the verified phone becomes a Keycloak session:

| | How | Keycloak gives | Costs |
|---|---|---|---|
| **A. Brokering (recommended)** | Steps: <ol><li>The app's client sends the person to Keycloak with `kc_idp_hint=phone`.</li><li>Keycloak passes them straight to the module's small phone OIDC provider in the engine. The engine draws the phone and code screens with the app's design system.</li><li>Keycloak takes the answer. The first-broker-login flow is set up to create the user silently (no review-profile page).</li></ol> | A real session, refresh tokens, sign-out, the user in the console, events | A few redirects the person does not notice. The engine has a minimal OIDC provider for one client: Keycloak |
| B. JWT Authorization Grant (26.6, supported) | The engine checks the code, creates or links the user through the Admin API, then exchanges its own signed assertion for Keycloak's token | The user in the console, disabling | No refresh token and a transient session: the engine keeps the session itself and repeats the grant every few minutes. Sign-out and sessions in Keycloak do not apply. Fits native mobile apps |
| C. The engine alone | The engine checks the code and issues its own session; Keycloak does not know about customers | — | The tenant's administrator does not see customers in Keycloak. Blocking is only in the model |

A Keycloak authenticator for SMS (the previous draft) is not needed. It was proposed only because the standard flow shows Keycloak's pages, and there the code step can only live inside Keycloak.

### 4.10. Development and tests

**Neither `reasonrd` nor the tests start containers.** An environment is a set of services reachable by URL: the engine, PostgreSQL, Keycloak, the integrations. Locally, `docker compose` starts it, as `reasonr dev` does today with the platform image. In Kubernetes it is ordinary deployments in a namespace.

A test isolates itself with a tenant: an ephemeral tenant on the server, as the `api` driver does. With a realm per tenant (§4.7), an ephemeral tenant gets an ephemeral realm through the Admin API. So one shared Keycloak serves every parallel worker.

| Mode | Keycloak | Use |
|---|---|---|
| `reasonrd dev` | None | Every day: the `Test` scheme and the portal |
| `reasonrd dev --auth keycloak=<url>` | A running Keycloak, with the tenant's realm created from the template | Checking registration, invitations, the phone sign-in |
| Model tests (`reasonrd test`) | None, `identity.fake.rr` | As today |
| The module's end-to-end suite | A shared Keycloak by URL, a realm per test | Locally with compose, in CI and in Kubernetes the same way |

**Kubernetes on a PaaS with minimal privileges:**
- no Docker socket and no privileged pods;
- no operators and no CRDs;
- non-root images.

The Keycloak image is non-root. Its cluster finds its nodes through the database (the default JDBC_PING), not through the Kubernetes API. Browser workers use the Playwright image with an in-memory `/dev/shm`. PostgreSQL is the PaaS's managed one, or a non-root image.

Workers scale by the pull model of plan 0018. The environment's services scale by their own replicas.

In the Keycloak dev mode, `reasonr-auth seed` creates a Keycloak user for every actor in the demos:
- with the same id: partial import accepts ids, so the uuids from the demos match;
- with one demo password.

**The end-to-end suite in the module's CI:**
- realm import;
- a sign-in through the browser on Keycloak's page (Playwright);
- refresh after the access token expires;
- sign-out and back-channel logout;
- registration → `registered` → a domain actor;
- an invitation by email (Mailpit in the compose);
- `Disable`, `Delete` and `forget` both ways;
- static roles, a service account, two tenants with the same phone.

### 4.11. Deployment

pilot-platform gets Keycloak:
- its database in the same PostgreSQL cluster;
- a keycloak-config-cli job with the generated realm;
- the realm template, applied for each tenant.

The same goes into reasonr-dist's examples.

## 5. What changes where

| Repository | Changes |
|---|---|
| reasonr-compiler | `persona` in demos (§3.4); RFC §19, §22, §23.3, §27.5, §31 |
| reasonr-engine | The portal API; `auth: oidc` with discovery; the BFF session and back-channel logout (closing WebSockets by `sid`); `SignedIn` after sign-in; the identity port is an external system, so nothing new there |
| reasonr-web | The runtime's sign-in moves behind an interface: test, BFF, PKCE. The portal page; `TestLogin` goes away |
| reasonr-auth | Everything Keycloak: the plugin, the integration, the realm template, the phone provider, seed, the CLI, the e2e suite, the environment for compose and Kubernetes |
| reasonr-dist | The plugin in the distribution; an integration test with Keycloak |
| pilot-model, pilot-ui, pilot-integrations, pilot-platform | Personas, registration through `registered`, invitations through `Identity`, Keycloak in the deployment, D5 |
| reasonr-skills | A skill: "add sign-in to a project" — and its only steps are `requires` and the ACL lines |

## 6. Universality

The contracts are neutral: OIDC in the engine, the session in the runtime, the portal API, and the external system `Auth.Identity` declared in the model. Keycloak is one implementation of them.

Another provider (Zitadel, Auth0, Entra ID) is another module with:
- its own realm or tenant generator;
- its own `Identity` integration.

The project's model does not change. A project with any OIDC provider and no module still gets sign-in, through `auth: oidc`. It goes without the lifecycle (invitations, disabling, deletion) and the generated realm.

## 7. Decisions to make

| | Question | Recommended | Alternative |
|---|---|---|---|
| D1 | Where the portal lives | **Decided:** the module's web package `@tycheg/reasonr-auth-web`, with no dependency on the runtime. The runtime's `App` takes it as `portal`; the built-in bundle and `reasonr-ui` builds pass it. It runs over the engine's neutral portal API | — |
| D2 | The browser session | **Decided:** the engine as BFF: `httpOnly` cookie, refresh and sign-out on the server | — |
| D3 | Where static roles are given | **Decided:** in Keycloak, by the tenant's administrator in their realm; the model only declares them | — |
| D4 | Clients | One per app in the tenant's realm: its own registration and sign-in (phone for customers, Keycloak's page for staff) | One for all apps |
| D5 | Customers' phone sign-in | **Decided:** brokering to the module's phone provider; the code through an SMS verification service (§4.9 A) | — |
| D9 | Tenants | **Decided:** a realm per tenant (§4.7); the same phone in two tenants is two customers | — |
| D6 | Events from Keycloak | Polling the events API | An event-listener SPI that pushes |
| D7 | The actor's label in the portal | **Decided:** by convention, like the automatic UI's label: the first string field; the second one is the detail that tells apart people with one name | `@label` on a field, if a model needs another one |
| D8 | Keycloak specifics in the engine | **Decided:** none. The engine speaks plain OpenID Connect (`auth: oidc`, the session); Keycloak lives in the module's realm generator and integration; no engine plugin | — |

## 8. Stages

| Stage | Result | Done when |
|---|---|---|
| **P1. The portal** | The portal API, the label by convention (D7), the portal page instead of `TestLogin`, its tests | In `reasonrd dev` on the pilot: Rider → Rider → Emma in four clicks, Office → Employee → a configurable role → an employee; a demo tenant on a production server; acting as someone for a support role |
| P2. Personas | `persona` in demos, the Suggested section | The pilot's demos name the people to try |
| **K1. Keycloak** | The realm generator and `--check`, `auth: keycloak` with discovery, `reasonrd dev --auth keycloak=<url>`, `seed`, ephemeral realms per test, the e2e sign-in locally (compose) and in Kubernetes | Signing in to the pilot's Rider through a real Keycloak as Emma |
| **K2. The session** | BFF, refresh, sign-out, back-channel logout, WebSocket by cookie | An app open for an hour works; sign-out in Keycloak closes it |
| **K3. User ↔ actor** | `SignedIn` from claims, `registered`, `Auth.Identity` with the fake, invitations, `Disable`, `Delete` | Self-registration in Rider; an employee invited by email signs in and accepts; a disabled one cannot sign in |
| K4. Events | Polling, `forget` both ways | Deleting in Keycloak forgets in the model, and the other way round |
| K5. Tenants and machines | A realm per tenant from the template, service accounts for integrations, Keycloak for agents | The pilot's integration service with client credentials; an MCP client signs in |
| K6. The phone | The phone provider and brokering (D5), the SMS verification service in the integrations | A rider signs in by phone on the app's own screens; pilot item D5 closed |
| K7. Deployment and docs | Keycloak in pilot-platform and reasonr-dist; RFC, README, cheatsheet, skills | A new project gets sign-in with `requires` and ACL lines only |

P1 does not depend on Keycloak and goes first. K1–K3 are the core of the Keycloak story. K4–K7 follow the pilot's needs.
