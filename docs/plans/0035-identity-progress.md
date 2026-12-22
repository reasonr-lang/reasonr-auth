# Plan 0035: progress

| | |
|---|---|
| **Plan** | [0035-identity.md](0035-identity.md) |
| **Branch** | `identity` in reasonr-auth, reasonr-engine, reasonr-web, reasonr-compiler |
| **Status** | Done 2026-12-08 but the release (0.7.3) |

## P1. The sign-in portal — done 2026-12-08

| Repository | What |
|---|---|
| reasonr-engine | `GET /app/_portal` and `GET /app/_portal/actors` in the app API (`appapi/portal.go`). Apps and their actor types, each with the identity actor it signs in as (the ACL's `actor Rider = Auth.User`, from `TypeInfo.Callers`). Static roles; the tenant's configurable roles (a role type is one with a `set<Permission>` field; the actor's roles field is a set of its ids). People: label, detail, state of the first machine, roles; filters by role and text; pages. Access: test mode and demo tenants for anyone (the test scheme counts as no credentials), otherwise a caller the impersonator allows (`ports.Impersonator.May`). `/app/_login` says `portal` and the demo tenants. The main store reads through `appapi.Options.Reader` (the `ingress.ui` wiring passes `Deps.State`). Tests: `TestPortal`, `TestPortalAccess` on `testdata/portal` |
| reasonr-auth | `web/`: npm `@reasonr/auth-web` 0.7.3, the `Portal` component with its own styles (light and dark, phone width). App → who → role → person; a role alone; a new user of an identity type; the recent sign-ins in `localStorage`; a new tab; tenants; in acting mode, people only. 10 tests (vitest). `make check` runs them; CI sets up Node |
| reasonr-web | `App` takes `portal` and shows it at `/ui/` and for an app without a session (test mode, demo tenants, a caller who acts as others). `signInAs` turns a choice into a test session (the identity actor, static roles, the tenant), or acting as the person; in this tab or a new one. `openSignedIn` hands a session to a new tab: the session handed over wins over a copied sessionStorage, and the copy's acting goes. The built-in bundle and the `reasonr-ui` entry pass the portal; React is deduplicated. 8 runtime tests |
| reasonr-compiler | RFC §31 (10-default-engine): the sign-in paragraph |

Checked on the pilot's demo data (`reasonrd dev`, Austin):
- Office → Employee → Dispatcher → an employee;
- Rider → search "emma moore" → Emma signs in to the rider app as `Auth.User`.

Release notes for 0.7.3: publish `@reasonr/auth-web` before reasonr-web, whose `app` and `vite` packages depend on it. Locally, `node_modules/@reasonr/auth-web` in reasonr-web links to `../reasonr-auth/web`.

## K1. Keycloak — done 2026-12-08

| Repository | What |
|---|---|
| reasonr-engine | `auth: oidc` (`auth.OIDC`, `auth.Issuers`). The issuer, with `{tenant}` at most once: a token's issuer names the tenant; a tenant segment holds letters, digits, `.`, `_`, `-`. Discovery is cached for an hour and keeps the previous document when the issuer is down; JWKS comes per issuer. Authenticators of one scheme combine (`auth.Either`): jwt for external systems and oidc for people. Tests: `TestOIDC` (two realms, keys, issuers, a single issuer), `TestEither` |
| reasonr-auth | Go module `github.com/reasonr-lang/reasonr-auth`, package `keycloak`: `Generate`, `PeopleRoles`, the Admin API (`Apply`, `AddUsers`, `Delete`, `Clients`), `People` (from the engine's portal API), `Seed`. The realm holds: a client per app (`client-jwt` with the engine's `jwks.url`, PKCE S256, redirect `/auth/callback`, back-channel logout, post-logout redirects), people's roles (external systems' roles excluded), a flat `roles` mapper; no self-registration, brute-force protection, access tokens of 5 minutes. `Apply` also opens the user profile: email and names not required (people with only a phone are not stopped to fill them), unmanaged attributes kept for administrators. `cmd/reasonr-auth`: `realm [--check]`, `apply`, `seed`. `env/compose.yaml`: Keycloak 26.8.2 in dev mode at :8180. Tests: `TestGenerate`, `TestSeed`; `TestApply` against a real Keycloak (`REASONR_KEYCLOAK`), each in a realm of its own deleted after (0.3 s). CI starts the compose and sets `REASONR_KEYCLOAK` |

Found on the way:
- A user without an id in a partial import must omit the field: an empty one makes Keycloak fail with a duplicate.
- Keycloak 26's default user profile requires email and names, and stops a sign-in to ask for them (VERIFY_PROFILE). The realm's `Apply` relaxes it.

## K2. The engine's session (BFF) — done 2026-12-08

| Repository | What |
|---|---|
| reasonr-engine | `internal/adapters/http/session`:
- `/auth/login` (state, nonce, PKCE in an encrypted `reasonr_login` cookie, a `back` path on this engine only);
- `/auth/callback` (the code is exchanged with the engine's client assertion, `Signer.Assertion`, ES256; the access token is checked by `oidc`, the ID token by the app's audience and the nonce);
- `/auth/me`, `/auth/logout` (the provider's end-session with `id_token_hint`), `/auth/backchannel-logout`.

The cookie is `reasonr_session`: AES-256-GCM, httpOnly, SameSite=Lax, Secure on https, about 2 KB; it holds the tenant, the client, the refresh and ID tokens, sid, sub and name. Access tokens are cached per instance and refreshed 30 s ahead (a third of a shorter life), one refresh per session. After a rotation, the old refresh token's entry hands the new session to requests still carrying the old cookie. `httpapi.Options.Sessions` sets `Authorization` before every route. CSRF: the cookie counts for GET and HEAD, for requests carrying `X-Reasonr-Session`, and for WebSockets whose Origin is the engine. Configuration: `ingress[].ui.auth.session: { public, key | key_env }`; the key is random in test mode; the engine's key comes from `integrations.auth` (test mode makes one). Tests: `TestSignIn`, `TestRefresh` (parallel requests, a rotation, a refused refresh), `TestBackchannelLogout` (a forged token is refused), `TestLoginChecks`, with `-race` |
| reasonr-web | `Login.session`. `engineSession` (`/auth/me`), `engineSignIn`, `engineSignOut`. A cookie session sends `X-Reasonr-Session` and opens the WebSocket with the `reasonr` subprotocol alone. With no session the runtime shows the app's `SignIn` with a hint, or a button; in test mode the portal also offers "Sign in with an account" (`onAccount`) |

Checked end to end with Keycloak 26.8.2 (compose) and `reasonrd dev` on the pilot:
1. Austin demo, realm applied, 349 users seeded.
2. Portal → Rider → "Sign in with an account" → Keycloak's page → Emma's phone and `demo` → the rider app as Emma Moore.
3. "Sign out" → Keycloak → back, `/auth/me` 401.
4. An administrator's "sign out" of Emma in Keycloak → the engine logs "session ended by the identity provider", and the next request is 401.

## K3. User ↔ actor — done 2026-12-08

| Repository | What |
|---|---|
| reasonr-engine | `session.SignedIn` calls `Auth.User.SignedIn` after each sign-in, as the person. Its one parameter is a value whose fields take the token's claims by name (snake case; `phone` is also `phone_number`; a missing claim is none, false or ""). A model without the command is left alone; a failure is logged. `ingress.ui.auth.session.signed_in` names another command, or "" for none. Test: `TestSignedIn` (a kernel on `testdata/portal`) |
| reasonr-auth | `Auth.User` keeps the profile: name, email, emailVerified, phone, locale. `registered` and `profileChanged`; `Sync` goes.
- Administrator (`authAdmin`) commands: `Invite` (@create; the model chooses the id), `Disable`, `Enable`, `SignOutEverywhere`, `Delete` (`forget`); `People` (text search) and `Account` queries; answers from role `identity`: `InviteFailed`, `Deleted`.
- The external system `Identity` (invite, disable, enable, signOut, remove) and its fake.
- Apps: `Account` (`MyAccount`) and `Accounts` (`People`, `Person` with the actions).
- Go: `identity.Service` over the Admin API (`Invite`: a partial import with the model's id, then `execute-actions-email` VERIFY_EMAIL and UPDATE_PASSWORD, leading to `/ui/<app>/`; `SetEnabled`, `SignOut`, `DeleteUser`, `GetUser`). `identity.Server` follows the engine's contract: the engine's ES256 JWT by its JWKS, run before the reply (a failure gets 502 and the engine retries), answers in the background. `reasonr-auth serve --test-auth`. The Admin client signs in again when its token (a minute) runs out.
- The realm gets SMTP (`--smtp`, `--from`) and `/ui/*` redirects; `env/compose.yaml` gets Mailpit.
- 13 model tests on memory, api and web with full coverage; Go tests against Keycloak and Mailpit (`TestIdentity`) |
| reasonr-compiler | A test may expect `alreadyExists`: the bytecode lacked it (a compiler fault); the bank example tests it |
| pilot-model | The account test gives the sign-in's profile; the German texts follow; the module from its checkout (`replace`) |

Found on the way:
- A user's id is unique across all of Keycloak's realms, not per realm. The model's ids are random uuids, so two tenants do not collide. Demo data copied with its ids into two tenants would.
- When the username (email) is taken, Keycloak's partial import with SKIP returns 200 with `SKIPPED` and the other user's id, not 409. `Invite` reads that as "someone else's email".
- A project connects its own flows to the module with an ACL file in the module's context (`src/contexts/Auth/<source>.acl.rr`). The compiler accepts it.

Checked end to end on the pilot (Keycloak, Mailpit, `reasonr-auth serve`, `reasonrd dev --integrations Identity=…`):
1. `Invite` as authAdmin sends Keycloak's email to Mailpit.
2. The link leads to setting a password.
3. Signing in through Keycloak gives a session whose `me` is the id the model chose, and the model knows the name and the email.
4. `Disable` reaches Keycloak.

## K4. Events from Keycloak — done 2026-12-08

`identity.Poller` reads the admin events of every realm but master (`Admin.Realms`, `Admin.UserDeletions`: USER DELETE, oldest first) every 30 s. Each account deleted in a console becomes `Auth.User.Deleted` for that tenant, and the model forgets the person. A realm is read from the service's start, then from the last event it saw; each event is answered once. The realm turns admin events on (`adminEventsEnabled`). `reasonr-auth serve` runs the poller. Test: `TestPoller` against Keycloak.

Checked on the pilot: deleting Olivia in Keycloak's console made the model forget her email within half a minute.

## K5. Machines — in part 2026-12-08

`reasonr-auth serve` answers the engine as an external system does (RFC §18): an HS256 token for every tenant (`tid: "*"`, role `identity`), signed with the secret the engine's `jwt` authentication shares (`--secret-env`, `REASONR_INTEGRATIONS_SECRET`), and the tenant in `X-Reasonr-Tenant`. `--test-auth` stays for `reasonrd dev`. Checked on the pilot: the engine with `oidc` and `jwt` on Bearer, and an invitation to a taken email answered with `InviteFailed`.

Left: service accounts in each realm for the external systems' roles (client credentials instead of the shared secret), Keycloak as the authorization server of MCP clients.

## K6. Customers sign in by phone — done 2026-12-08

| Repository | What |
|---|---|
| reasonr-engine | `session.Phone`: the engine as a small OpenID Connect provider of verified phones at `/auth/phone/`.
- Endpoints: discovery, `authorize` (only a broker endpoint of a trusted issuer, only from a sign-in the app started), `state`, `start`, `verify` (`X-Reasonr-Session`), `token`.
- The flow lives in an encrypted cookie `reasonr_phone`. The code is sealed with the session key, lasts a minute, and works once.
- The identity provider authenticates by its realm's key: `private_key_jwt`, checked by the realm's JWKS before the code is used up.
- The ID token is signed by the engine's key (`Signer.Sign`): `sub` and `phone_number` are the phone in E.164, `phone_number_verified`.
- The verifier is `PhoneVerifier`: `TwilioVerify` (Verifications and VerificationCheck), or `TestVerifier` in test mode, whose code is `000000`.
- Configuration: `ui.auth.session.phone: { client, verify: { type: twilio, account_env, token_env, service } }`.
- Tests: `TestPhone`, `TestTwilioVerify` |
| reasonr-auth | `keycloak.Options.Phone` and `apply --phone Rider,Driver`:
- the identity provider `phone` (oidc; tokens and keys from the engine's internal address; private_key_jwt RS256; the login hint passed on);
- mappers: the username and `phone_number` from the claim;
- the flow `phone first sign-in` (create the user if unique, else link automatically);
- the flow `phone browser` (cookie, else the redirector to `phone`), bound to the apps' clients by a flow id derived from the realm.

A realm made before the phone sign-in is refused by `apply`: a partial import takes no flows. Make it again, or apply with keycloak-config-cli |
| reasonr-web | `?_phone=1`: `usePhoneStep` (state, start, verify, then on to the provider), `SignInProps.phone`, and the plain `PhoneForm` without a screen of the app's own. Tests: `phone.test.tsx` |
| pilot-ui | Theya's `SignIn` asks the code ("Enter the code we texted to …", send a new code) and, without a hint, the number. A wrong code and an expired sign-in say so. `signin.test.tsx` |

Found on the way: Keycloak's "detect existing broker user" in a subflow after "create user if unique" fails the first sign-in (`invalid_user_credentials`). Keycloak's own "automatically link" flow is two alternatives: create user if unique, then automatically set existing user.

Checked end to end (Keycloak 26.8.2, the pilot on `reasonrd dev`, pilot-ui's Theya):
1. Rider → the account → Keycloak redirects at once to the engine → Theya asks the number → the code screen → `000000` → the rider app as Emma, with her id from the demo (linked by her phone).
2. A new phone becomes a user silently, and the model registers it with the phone.

## K7. Deployment and docs — in part 2026-12-08

- `env/k8s` (kustomize): Keycloak 26.8.2 in dev mode and Mailpit, non-root (uid 1000), capabilities dropped, RuntimeDefault seccomp, readiness and startup probes on Keycloak's management port. The administrator is a generated test secret. `kubectl kustomize env/k8s` renders it, and Mailpit was checked running as uid 1000. **Not applied to a cluster yet: none at hand.**
- The skill `reasonr-signin` (reasonr-skills).
- RFC §31 (sign-in, oidc, session, phone), the runtime's interface, this README.

Left: Keycloak in pilot-platform's deployment (`start` on PostgreSQL, keycloak-config-cli with the generated realm); K5's service accounts per realm and Keycloak as the MCP clients' authorization server; the release 0.7.3.

## K5. Machines — done 2026-12-08

- **reasonr-engine:**
  - `auth: oidc` has `machine` (the claim of a service account's token, `client_id`): such a caller has roles and no actor.
  - The MCP resource metadata replaces `{tenant}` with the request's tenant.
  - Tests: `TestOIDC`, `TestProtectedResource`.
- **reasonr-auth:**
  - `SystemRoles`; a client `system-<role>` per external system role, whose secret is derived from one master secret and the realm (`SystemSecret`, HMAC-SHA256).
  - The systems' roles become realm roles. `Apply` gives each service account its role through the Admin API, because an import does not.
  - The public client `mcp` (`--agents`).
  - `ClientCredentials` caches a tenant's token.
  - `serve` answers the engine as the service account when `REASONR_SYSTEMS_SECRET` is set.
  - Test: `TestSystems` against Keycloak.
- **Checked on the pilot:** the engine with `oidc` and `machine: client_id` only (no shared secret). An invitation to a taken email was answered with `InviteFailed` by the service account of role `identity`.

## K7. Deployment — done 2026-12-08

- **pilot-platform** (branch `identity`):
  - `engine.yaml` signs in through Keycloak: oidc per tenant with machines, the session with the phone through Twilio Verify, and jwt kept for the integration service.
  - `make realm TENANT=…` generates the realm from the pinned model: phone for Rider and Driver, `mcp`, mail.
  - `deploy/keycloak` applies it with keycloak-config-cli (a non-root Job). The realms hold the service accounts' secrets and are never committed.
- **Not run against a cluster:** none at hand. The image's `fareline-engine check` needs reasonrd 0.7.3 for the new keys.

## K5. Machines — finished 2026-12-09

The stage's "done when" is met: the pilot's integration service answers with client credentials, and an MCP client signs in.
- **pilot-integrations:** `fareline-integrations --keycloak <address>` answers as the service account `system-<role>` of the tenant's realm, its secret derived from `REASONR_SYSTEMS_SECRET`; the token is cached per tenant and role. Tests: `TestServiceAccounts` (a fake token endpoint), `TestKeycloak` (the robot's query through a real Keycloak and engine; the geocoder's account is refused it).
- **pilot-platform:** `engine.yaml` has no `jwt` and no shared secret: people and machines sign in through the realm.
- **reasonr-engine:**
  - `/mcp` needs credentials on every request, `initialize` too. Before, `initialize` was answered without them, so an agent never started the sign-in.
  - The 401 of `/mcp` names the protected resource metadata (`WWW-Authenticate: Bearer resource_metadata="…"`, with the request's tenant).
  - A query whose result is a list works as a tool. Before, it was a JSON-RPC error.
  - Tests: `TestProtectedResource`, `TestMCP`.
- **reasonr-auth:** `TestAgents`. The engine refuses an agent with the metadata's address; the realm's RFC 8414 metadata; the person signs in through `mcp` with PKCE on a loopback port; `initialize`, `tools/list` and `tools/call` with the person's roles. It needs reasonrd 0.7.4.
- **Checked on the pilot:** the same flow by hand against the pilot's realm. An administrator sees 344 tools and the argument-free queries open to the role answer.
- **Not checked:** a real agent's client (Claude Code and others) on a person's machine, because the sign-in opens a browser.

## K7. Keycloak in pilot-platform's deployment — done 2026-12-09

Checked on kind with a test PostgreSQL. Two findings that dev mode hid:
- **The realm imported whole lacked what `apply` gives through the Admin API.** Its service accounts had no roles, and its user profile required an email and names and dropped `phone_number`, so a rider signing in by phone would have been asked for an email. Now the realm itself has:
  - the service accounts' users with their roles;
  - `service_account` among the system clients' scopes, for the `client_id` claim;
  - the user profile as a component (`userprofile.json`: Keycloak 26's default, only the username required, unmanaged attributes kept).
  - Test: `TestProfile`; `TestSystems` now covers the created realm.
- **Keycloak in production mode refuses plain-HTTP addresses** that are not local, so `--internal http://fareline-engine:8080` failed the import. pilot-platform's realm calls the engine at its public address.

pilot-platform:
- `deploy/keycloak/keycloak.yaml`: `start` on PostgreSQL, two replicas (jdbc-ping), behind the proxy, non-root.
- The realm job made the realm from scratch and ran again without changes. The tokens of `system-stripe`, `system-matching` and `system-identity` carry their roles, `client_id` and the public issuer.
- Not run there: the engine.
