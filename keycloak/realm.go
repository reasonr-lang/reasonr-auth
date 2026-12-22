// Package keycloak makes a tenant's Keycloak realm from the model (plan
// 0035, §4.1) and applies it through Keycloak's Admin API: a client per
// app, the model's static roles as realm roles, the token mappers the
// engine expects. The realm is generated, never edited by hand: a change of
// the model's apps or roles is a change of the realm.
package keycloak

import (
	_ "embed"
	"slices"
	"strings"

	reasonr "github.com/reasonr-lang/reasonr-compiler"
)

// Options say where the engine is.
type Options struct {
	// Tenant is the realm's name: a realm per tenant.
	Tenant string
	// Engine is the engine's address as browsers see it: the clients'
	// redirect URIs and origins.
	Engine string
	// Internal is the engine's address as Keycloak reaches it: its keys
	// (the clients authenticate with private_key_jwt) and back-channel
	// sign-out; "" — Engine.
	Internal string
	// Title is the realm's display name; "" — the tenant.
	Title string
	// SMTP is the mail server Keycloak sends its emails through (an
	// invitation, a password reset): host:port; "" — none.
	SMTP string
	// From is the sender of those emails.
	From string
	// Phone are the customer apps that sign in by phone on their own
	// screens: the engine's phone provider, brokered (phone.go).
	Phone []string
	// SystemSecret is the master secret of the external systems' service
	// accounts (systems.go); none — no service accounts.
	SystemSecret []byte
	// Agents: the public client mcp for AI agents (PKCE, loopback redirects).
	Agents bool
}

// Realm is a Keycloak realm representation: the part the generator sets.
type Realm struct {
	Realm                 string            `json:"realm"`
	Enabled               bool              `json:"enabled"`
	DisplayName           string            `json:"displayName,omitempty"`
	SSLRequired           string            `json:"sslRequired"`
	RegistrationAllowed   bool              `json:"registrationAllowed"`
	LoginWithEmailAllowed bool              `json:"loginWithEmailAllowed"`
	ResetPasswordAllowed  bool              `json:"resetPasswordAllowed"`
	BruteForceProtected   bool              `json:"bruteForceProtected"`
	AccessTokenLifespan   int               `json:"accessTokenLifespan"`
	SSOSessionIdle        int               `json:"ssoSessionIdleTimeout"`
	SSOSessionMax         int               `json:"ssoSessionMaxLifespan"`
	RevokeRefreshToken    bool              `json:"revokeRefreshToken"`
	SMTPServer            map[string]string `json:"smtpServer,omitempty"`
	AdminEventsEnabled    bool              `json:"adminEventsEnabled"`
	Roles                 *Roles            `json:"roles,omitempty"`
	Clients               []Client          `json:"clients,omitempty"`
	Users                 []User            `json:"users,omitempty"`
	// The phone sign-in (phone.go).
	IdentityProviders       []IdentityProvider       `json:"identityProviders,omitempty"`
	IdentityProviderMappers []IdentityProviderMapper `json:"identityProviderMappers,omitempty"`
	AuthenticationFlows     []Flow                   `json:"authenticationFlows,omitempty"`
	AuthenticatorConfig     []AuthenticatorConfig    `json:"authenticatorConfig,omitempty"`
	// Components: the user profile (userProfile).
	Components map[string][]Component `json:"components,omitempty"`
}

// Component is a realm component: a provider and its configuration.
type Component struct {
	Name          string              `json:"name"`
	ProviderID    string              `json:"providerId"`
	SubComponents map[string]any      `json:"subComponents"`
	Config        map[string][]string `json:"config"`
}

// profileJSON is the realm's user profile: Keycloak's default but nothing
// is required besides the username, since a person may have only a phone
// (riders and drivers sign in by it), so Keycloak never stops a sign-in to
// ask for an email or names; attributes the profile does not declare
// (phone_number) are kept, for administrators.
//
//go:embed userprofile.json
var profileJSON string

// userProfile is the user profile as a component of the realm: a realm
// imported whole (keycloak-config-cli, Keycloak's import) gets it too.
func userProfile() map[string][]Component {
	return map[string][]Component{"org.keycloak.userprofile.UserProfileProvider": {{
		Name: "declarative-user-profile", ProviderID: "declarative-user-profile", SubComponents: map[string]any{},
		Config: map[string][]string{"kc.user.profile.config": {profileJSON}},
	}}}
}

// Roles are the realm's roles.
type Roles struct {
	Realm []Role `json:"realm"`
}

// Role is a realm role.
type Role struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

// Client is an OpenID Connect client: an app of the model.
type Client struct {
	ClientID                  string            `json:"clientId"`
	Name                      string            `json:"name,omitempty"`
	Enabled                   bool              `json:"enabled"`
	Protocol                  string            `json:"protocol"`
	PublicClient              bool              `json:"publicClient"`
	ClientAuthenticatorType   string            `json:"clientAuthenticatorType"`
	Secret                    string            `json:"secret,omitempty"`
	StandardFlowEnabled       bool              `json:"standardFlowEnabled"`
	DirectAccessGrantsEnabled bool              `json:"directAccessGrantsEnabled"`
	ImplicitFlowEnabled       bool              `json:"implicitFlowEnabled"`
	ServiceAccountsEnabled    bool              `json:"serviceAccountsEnabled"`
	FrontchannelLogout        bool              `json:"frontchannelLogout"`
	RootURL                   string            `json:"rootUrl,omitempty"`
	BaseURL                   string            `json:"baseUrl,omitempty"`
	RedirectURIs              []string          `json:"redirectUris"`
	WebOrigins                []string          `json:"webOrigins"`
	Attributes                map[string]string `json:"attributes"`
	ProtocolMappers           []Mapper          `json:"protocolMappers"`
	// DefaultClientScopes: the scopes of every token; empty — Keycloak's.
	DefaultClientScopes []string `json:"defaultClientScopes,omitempty"`
	// FlowOverrides are the client's own flows by kind (browser): flow ids.
	FlowOverrides map[string]string `json:"authenticationFlowBindingOverrides,omitempty"`
}

// Mapper is a protocol mapper: a claim of the tokens.
type Mapper struct {
	Name           string            `json:"name"`
	Protocol       string            `json:"protocol"`
	ProtocolMapper string            `json:"protocolMapper"`
	Config         map[string]string `json:"config"`
}

// User is a realm user (seed).
type User struct {
	ID            string              `json:"id,omitempty"`
	Username      string              `json:"username"`
	Enabled       bool                `json:"enabled"`
	FirstName     string              `json:"firstName,omitempty"`
	LastName      string              `json:"lastName,omitempty"`
	Email         string              `json:"email,omitempty"`
	EmailVerified bool                `json:"emailVerified"`
	Attributes    map[string][]string `json:"attributes,omitempty"`
	RealmRoles    []string            `json:"realmRoles,omitempty"`
	Credentials   []Credential        `json:"credentials,omitempty"`
	// ServiceAccountClientID makes the user a client's service account.
	ServiceAccountClientID string `json:"serviceAccountClientId,omitempty"`
}

// Credential is a user's password.
type Credential struct {
	Type      string `json:"type"`
	Value     string `json:"value"`
	Temporary bool   `json:"temporary"`
}

// Generate makes the tenant's realm from the model: a client per app, the
// static roles of people (the model's roles but those external systems
// answer with), and the defaults of plan 0035: no self-registration on
// Keycloak's pages, brute-force protection, access tokens of 5 minutes.
func Generate(m *reasonr.Model, o Options) *Realm {
	internal := strings.TrimSuffix(cmpOr(o.Internal, o.Engine), "/")
	engine := strings.TrimSuffix(o.Engine, "/")
	r := &Realm{
		Realm: o.Tenant, Enabled: true, DisplayName: cmpOr(o.Title, o.Tenant), SSLRequired: "external",
		LoginWithEmailAllowed: true, ResetPasswordAllowed: true, BruteForceProtected: true,
		AccessTokenLifespan: 300, SSOSessionIdle: 1800, SSOSessionMax: 36000,
		AdminEventsEnabled: true, // the integration reads deletions in the console (identity.Poller)
		Roles:              &Roles{Realm: []Role{}},
		Components:         userProfile(),
	}
	if host, port, ok := strings.Cut(o.SMTP, ":"); ok {
		r.SMTPServer = map[string]string{"host": host, "port": port, "from": cmpOr(o.From, "noreply@"+host), "fromDisplayName": r.DisplayName,
			"auth": "false", "ssl": "false", "starttls": "false"}
	}
	for _, name := range PeopleRoles(m.Schema()) {
		r.Roles.Realm = append(r.Roles.Realm, Role{Name: name, Description: "A role of the model, given to people here"})
	}
	for _, app := range m.UI().Apps {
		r.Clients = append(r.Clients, Client{
			ClientID: app.Name, Name: cmpOr(app.Title, app.Name), Enabled: true, Protocol: "openid-connect",
			ClientAuthenticatorType: "client-jwt", StandardFlowEnabled: true,
			RootURL: engine, BaseURL: "/ui/" + app.Name + "/",
			// The callback, and the app itself: an invitation's email leads there.
			RedirectURIs: []string{engine + "/auth/callback", engine + "/ui/*"}, WebOrigins: []string{engine},
			Attributes: map[string]string{
				"pkce.code.challenge.method":          "S256",
				"use.jwks.url":                        "true",
				"jwks.url":                            internal + "/.well-known/jwks.json",
				"token.endpoint.auth.signing.alg":     "ES256",
				"backchannel.logout.url":              internal + "/auth/backchannel-logout",
				"backchannel.logout.session.required": "true",
				"post.logout.redirect.uris":           engine + "/*",
			},
			ProtocolMappers: []Mapper{rolesMapper(), phoneMapper()},
		})
	}
	systems(r, m.Schema(), o)
	if len(o.Phone) > 0 {
		phone(r, engine, internal, o.Phone)
	}
	return r
}

// rolesMapper puts the realm roles into a flat roles claim: the engine's
// oidc authentication reads roles by default.
func rolesMapper() Mapper {
	return Mapper{Name: "roles", Protocol: "openid-connect", ProtocolMapper: "oidc-usermodel-realm-role-mapper",
		Config: map[string]string{"claim.name": "roles", "multivalued": "true", "jsonType.label": "String",
			"access.token.claim": "true", "id.token.claim": "false", "userinfo.token.claim": "true", "introspection.token.claim": "true"}}
}

// phoneMapper puts the user's phone_number attribute into the tokens: the
// engine passes it to the model with the rest of the profile.
func phoneMapper() Mapper {
	return Mapper{Name: "phone number", Protocol: "openid-connect", ProtocolMapper: "oidc-usermodel-attribute-mapper",
		Config: map[string]string{"user.attribute": "phone_number", "claim.name": "phone_number", "jsonType.label": "String",
			"access.token.claim": "true", "id.token.claim": "true", "userinfo.token.claim": "true", "introspection.token.claim": "true"}}
}

// PeopleRoles are the model's roles people have: every role but those
// external systems answer with (external(role) System), which get service
// accounts instead.
func PeopleRoles(s *reasonr.Schema) []string {
	systems := map[string]bool{}
	for i := range s.Types {
		if t := &s.Types[i]; t.Kind == reasonr.TypeExternal && t.Role != "" {
			systems[t.Role] = true
		}
	}
	var out []string
	for _, r := range s.Roles {
		if !systems[r] {
			out = append(out, r)
		}
	}
	slices.Sort(out)
	return out
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
