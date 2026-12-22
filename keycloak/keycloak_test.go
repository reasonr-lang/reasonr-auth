package keycloak_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/reasonr-lang/reasonr-auth/keycloak"
	"github.com/reasonr-lang/reasonr-auth/keycloak/keycloaktest"
	reasonr "github.com/reasonr-lang/reasonr-compiler"
)

// each runs test on the Admin API of a Keycloak in the test's process
// (keycloaktest), and of the one at REASONR_KEYCLOAK (the module's
// env/compose.yaml) when it is set. The administrator is admin, the
// password KEYCLOAK_ADMIN_PASSWORD (admin by default) on the real one.
func each(t *testing.T, test func(t *testing.T, k *keycloak.Admin)) {
	t.Run("fake", func(t *testing.T) {
		test(t, &keycloak.Admin{URL: keycloaktest.New(t).URL, User: "admin", Password: "admin"})
	})
	if url := os.Getenv("REASONR_KEYCLOAK"); url != "" {
		t.Run("keycloak", func(t *testing.T) {
			test(t, &keycloak.Admin{URL: url, User: "admin", Password: cmpOr(os.Getenv("KEYCLOAK_ADMIN_PASSWORD"), "admin")})
		})
	}
}

// realAdmin is the Admin API of the Keycloak at REASONR_KEYCLOAK; the test
// is skipped without it: a person's sign-in through its pages.
func realAdmin(t *testing.T) *keycloak.Admin {
	url := os.Getenv("REASONR_KEYCLOAK")
	if url == "" {
		t.Skip("REASONR_KEYCLOAK is not set: no Keycloak to sign in through")
	}
	return &keycloak.Admin{URL: url, User: "admin", Password: cmpOr(os.Getenv("KEYCLOAK_ADMIN_PASSWORD"), "admin")}
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// ephemeral is a realm of a test, as an ephemeral tenant has: deleted after.
func ephemeral(t *testing.T, k *keycloak.Admin) string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	name := "t" + hex.EncodeToString(b)
	t.Cleanup(func() { _ = k.Delete(context.Background(), name) })
	return name
}

// TestApply: a realm is created from the model, applied again without
// change, and its users are added once, with their ids.
func TestApply(t *testing.T) {
	each(t, func(t *testing.T, k *keycloak.Admin) {
		ctx := context.Background()
		m, err := reasonr.Build("../src", reasonr.Options{})
		if err != nil {
			t.Fatal(err)
		}
		realm := ephemeral(t, k)
		r := keycloak.Generate(m, keycloak.Options{Tenant: realm, Engine: "http://localhost:8080"})
		if created, err := k.Apply(ctx, r); err != nil || !created {
			t.Fatalf("create: %v %v", created, err)
		}
		if created, err := k.Apply(ctx, r); err != nil || created {
			t.Fatalf("again: %v %v", created, err)
		}
		clients, err := k.Clients(ctx, realm)
		if err != nil || !slices.Contains(clients, "Account") {
			t.Fatalf("the clients: %v %v", clients, err)
		}
		users := keycloak.Seed([]keycloak.Person{{ID: "0f7a3c52-1d2e-4c1b-9a77-3c9d6b0e4a10", Label: "Emma Moore", Detail: "+15125550101"}},
			keycloak.PeopleRoles(m.Schema()), "demo")
		if added, err := k.AddUsers(ctx, realm, users); err != nil || added != 2 {
			t.Fatalf("users: %d %v", added, err)
		}
		if added, err := k.AddUsers(ctx, realm, users); err != nil || added != 0 {
			t.Fatalf("users again: %d %v", added, err)
		}
	})
}

// TestSystems: an external system's service account in the tenant's realm
// gets a token with its role and client_id (a machine for the engine);
// the agents' client is there.
func TestSystems(t *testing.T) {
	each(t, func(t *testing.T, k *keycloak.Admin) {
		ctx := context.Background()
		m, err := reasonr.Build("../src", reasonr.Options{})
		if err != nil {
			t.Fatal(err)
		}
		realm := ephemeral(t, k)
		master := []byte("systems")
		if _, err := k.Apply(ctx, keycloak.Generate(m, keycloak.Options{Tenant: realm, Engine: "http://localhost:8080", SystemSecret: master, Agents: true})); err != nil {
			t.Fatal(err)
		}
		clients, _ := k.Clients(ctx, realm)
		if !slices.Contains(clients, "system-identity") || !slices.Contains(clients, "mcp") {
			t.Fatalf("the clients: %v", clients)
		}
		cc := &keycloak.ClientCredentials{Keycloak: k.URL, Role: "identity", Master: master}
		tok, err := cc.Token(ctx, realm)
		if err != nil {
			t.Fatal(err)
		}
		parts := strings.Split(strings.TrimPrefix(tok, "Bearer "), ".")
		b, _ := base64.RawURLEncoding.DecodeString(parts[1])
		var claims struct {
			Roles    []string `json:"roles"`
			ClientID string   `json:"client_id"`
		}
		_ = json.Unmarshal(b, &claims)
		if !slices.Contains(claims.Roles, "identity") || claims.ClientID != "system-identity" {
			t.Fatalf("the token's claims: %s", b)
		}
		if again, _ := cc.Token(ctx, realm); again != tok {
			t.Fatal("the token is not cached")
		}
		if _, err := (&keycloak.ClientCredentials{Keycloak: k.URL, Role: "identity", Master: []byte("other")}).Token(ctx, realm); err == nil {
			t.Fatal("another master secret signs in")
		}
	})
}
