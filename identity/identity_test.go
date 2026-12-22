package identity_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/reasonr-lang/reasonr-auth/identity"
	"github.com/reasonr-lang/reasonr-auth/keycloak"
	"github.com/reasonr-lang/reasonr-auth/keycloak/keycloaktest"
	reasonr "github.com/reasonr-lang/reasonr-compiler"
)

// each runs test on a Keycloak in the test's process (keycloaktest),
// whose emails are not sent, and on the Keycloak of the module's
// env/compose.yaml (REASONR_KEYCLOAK) with its Mailpit (REASONR_MAILPIT,
// the API of http://localhost:8025 by default) when it is set.
func each(t *testing.T, test func(t *testing.T, k *keycloak.Admin, mail string)) {
	t.Run("fake", func(t *testing.T) {
		test(t, &keycloak.Admin{URL: keycloaktest.New(t).URL, User: "admin", Password: "admin"}, "-")
	})
	if url := os.Getenv("REASONR_KEYCLOAK"); url != "" {
		t.Run("keycloak", func(t *testing.T) {
			pw := os.Getenv("KEYCLOAK_ADMIN_PASSWORD")
			if pw == "" {
				pw = "admin"
			}
			test(t, &keycloak.Admin{URL: url, User: "admin", Password: pw}, os.Getenv("REASONR_MAILPIT"))
		})
	}
}

func id() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	h := hex.EncodeToString(b)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// TestIdentity: the requests of Auth.Identity in a realm of the test's own:
// an invitation makes the account with the model's id and sends
// Keycloak's email; an email that is someone else's is answered with
// InviteFailed; disabling, enabling, signing out and deleting.
func TestIdentity(t *testing.T) {
	each(t, func(t *testing.T, k *keycloak.Admin, mail string) {
		ctx := context.Background()
		m, err := reasonr.Build("../src", reasonr.Options{})
		if err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 4)
		_, _ = rand.Read(b)
		realm := "t" + hex.EncodeToString(b)
		t.Cleanup(func() { _ = k.Delete(context.Background(), realm) })
		if _, err := k.Apply(ctx, keycloak.Generate(m, keycloak.Options{Tenant: realm, Engine: "http://localhost:8080", SMTP: "mailpit:1025", From: "auth@example.com"})); err != nil {
			t.Fatal(err)
		}
		s := &identity.Service{Admin: k, Engine: "http://localhost:8080"}
		maria := id()
		email := "maria." + hex.EncodeToString(b) + "@example.com"
		call := func(request string, args map[string]any) *identity.Answer {
			t.Helper()
			body, _ := json.Marshal(args)
			a, err := s.Handle(ctx, realm, request, body)
			if err != nil {
				t.Fatalf("%s: %v", request, err)
			}
			return a
		}

		if a := call("invite", map[string]any{"userId": maria, "email": email, "name": "Maria Lopez", "appName": "Account"}); a != nil {
			t.Fatalf("an invitation answered %+v", a)
		}
		u, err := k.GetUser(ctx, realm, maria)
		if err != nil || u == nil || u.Email != email || !u.Enabled {
			t.Fatalf("the invited account: %+v %v", u, err)
		}
		if mail != "-" {
			if !mailed(t, firstNonEmpty(mail, "http://localhost:8025"), email) {
				t.Errorf("no invitation email to %s", email)
			}
		}
		a := call("invite", map[string]any{"userId": id(), "email": email, "name": nil, "appName": "Account"})
		if a == nil || a.Path != "/api/Auth.User/"+strings.Split(a.Path, "/")[3]+"/InviteFailed" || a.Args.(map[string]string)["reason"] == "" {
			t.Fatalf("an email that is someone else's: %+v", a)
		}

		call("disable", map[string]any{"userId": maria})
		if u, _ := k.GetUser(ctx, realm, maria); u.Enabled {
			t.Fatal("disabled, the account still signs in")
		}
		call("enable", map[string]any{"userId": maria})
		if u, _ := k.GetUser(ctx, realm, maria); !u.Enabled {
			t.Fatal("enabled, the account does not sign in")
		}
		call("signOut", map[string]any{"userId": maria})
		call("remove", map[string]any{"userId": maria})
		if u, _ := k.GetUser(ctx, realm, maria); u != nil {
			t.Fatalf("the account is still there: %+v", u)
		}
		call("remove", map[string]any{"userId": maria}) // gone already: fine
	})
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// mailed reports whether Mailpit got a message to the address.
func mailed(t *testing.T, mailpit, to string) bool {
	for range 20 {
		resp, err := http.Get(mailpit + "/api/v1/search?query=" + "to:" + to)
		if err == nil {
			var r struct{ Total int }
			_ = json.NewDecoder(resp.Body).Decode(&r)
			resp.Body.Close()
			if r.Total > 0 {
				return true
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	return false
}
