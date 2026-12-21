package keycloak_test

import (
	"testing"

	"github.com/reasonr-lang/reasonr-auth/keycloak"
	reasonr "github.com/reasonr-lang/reasonr-compiler"
)

// TestGenerate: the module's own model makes a realm with a client per
// app, signed in to by the engine's key, the module's role, and the
// engine's addresses for browsers and for Keycloak.
func TestGenerate(t *testing.T) {
	m, err := reasonr.Build("../src", reasonr.Options{})
	if err != nil {
		t.Fatal(err)
	}
	r := keycloak.Generate(m, keycloak.Options{Tenant: "acme", Engine: "https://app.example.com/", Internal: "http://engine:8080"})
	if r.Realm != "acme" || r.DisplayName != "acme" || r.RegistrationAllowed || !r.BruteForceProtected || r.AccessTokenLifespan != 300 {
		t.Fatalf("the realm: %+v", r)
	}
	if len(r.Roles.Realm) != 2 || r.Roles.Realm[0].Name != "authAdmin" || r.Roles.Realm[1].Name != "identity" {
		t.Fatalf("the roles: %+v", r.Roles)
	}
	if len(r.Clients) != 2 || r.Clients[1].ClientID != "Accounts" {
		t.Fatalf("the clients: %+v", r.Clients)
	}
	c := r.Clients[0]
	if c.ClientID != "Account" || c.PublicClient || c.ClientAuthenticatorType != "client-jwt" || c.DirectAccessGrantsEnabled ||
		c.RedirectURIs[0] != "https://app.example.com/auth/callback" || c.RedirectURIs[1] != "https://app.example.com/ui/*" || c.BaseURL != "/ui/Account/" {
		t.Fatalf("the app's client: %+v", c)
	}
	for k, want := range map[string]string{
		"jwks.url":                   "http://engine:8080/.well-known/jwks.json",
		"backchannel.logout.url":     "http://engine:8080/auth/backchannel-logout",
		"pkce.code.challenge.method": "S256",
		"post.logout.redirect.uris":  "https://app.example.com/*",
	} {
		if c.Attributes[k] != want {
			t.Errorf("%s: %q, want %q", k, c.Attributes[k], want)
		}
	}
	if len(c.ProtocolMappers) != 2 || c.ProtocolMappers[0].Config["claim.name"] != "roles" || c.ProtocolMappers[1].Config["claim.name"] != "phone_number" {
		t.Fatalf("the roles claim: %+v", c.ProtocolMappers)
	}
}

// TestSeed: users keep the people's ids; a phone or an email is the
// username, else the name with the id's start; each static role gets a
// user of its name.
func TestSeed(t *testing.T) {
	us := keycloak.Seed([]keycloak.Person{
		{ID: "11111111-0000", Label: "Emma Moore", Detail: "+15125550101"},
		{ID: "22222222-0000", Label: "Adam Lee", Detail: "Adam@Example.com"},
		{ID: "33333333-0000", Label: "Zoë O'Neil"},
		{ID: "44444444-0000", Label: "Emma Moore", Detail: "+15125550101"},
	}, []string{"admin"}, "demo")
	want := []struct{ id, user, email string }{
		{"11111111-0000", "+15125550101", ""},
		{"22222222-0000", "adam@example.com", "adam@example.com"},
		{"33333333-0000", "zo.o.neil.3333", ""},
		{"44444444-0000", "+15125550101.44444444", ""},
		{"", "admin", ""},
	}
	if len(us) != len(want) {
		t.Fatalf("users: %+v", us)
	}
	for i, w := range want {
		u := us[i]
		if u.ID != w.id || u.Username != w.user || u.Email != w.email || !u.Enabled || u.Credentials[0].Value != "demo" {
			t.Errorf("%d: %+v, want %+v", i, u, w)
		}
	}
	if us[0].Attributes["phone_number"][0] != "+15125550101" || us[0].FirstName != "Emma" || us[0].LastName != "Moore" {
		t.Errorf("the phone and the name: %+v", us[0])
	}
	if us[4].RealmRoles[0] != "admin" {
		t.Errorf("the role's user: %+v", us[4])
	}
}
