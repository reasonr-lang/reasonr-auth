package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/reasonr-lang/reasonr-auth/keycloak/keycloaktest"
)

func auth(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut strings.Builder
	code := run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

// portal is an engine's sign-in portal of two people: a rider with a phone
// and one with a name only, on two pages.
func portal(t *testing.T) string {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/app/_portal":
			fmt.Fprint(w, `{"apps":[{"actors":[{"type":"Auth.User","signInAs":"Auth.User","new":true},{"type":"Riders.Rider","signInAs":"Auth.User"}]}]}`)
		case r.URL.Path == "/app/_portal/actors" && r.URL.Query().Get("after") == "":
			fmt.Fprint(w, `{"items":[{"id":"0f7a3c52-1d2e-4c1b-9a77-3c9d6b0e4a10","label":"Emma Moore","detail":"+15125550101"}],"next":"p2"}`)
		case r.URL.Path == "/app/_portal/actors":
			fmt.Fprint(w, `{"items":[{"id":"1a2b3c4d-1d2e-4c1b-9a77-3c9d6b0e4a11","label":"Noah","detail":""}],"next":null}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// TestRealm: realm prints the tenant's realm from the model, --check
// passes on the same and names a difference; a model with errors fails.
func TestRealm(t *testing.T) {
	code, out, errOut := auth(t, "realm", "--tenant", "acme", "--smtp", "mail:1025", "--from", "auth@acme.example", "--phone", "Rider", "--agents", "../../src")
	if code != 0 || !strings.Contains(out, `"realm": "acme"`) || !strings.Contains(out, `"clientId": "mcp"`) {
		t.Fatalf("realm: %d %s", code, errOut)
	}
	file := filepath.Join(t.TempDir(), "realm.json")
	if err := os.WriteFile(file, []byte(out), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := auth(t, "realm", "--tenant", "acme", "--smtp", "mail:1025", "--from", "auth@acme.example", "--phone", "Rider", "--agents", "--check", file, "../../src"); code != 0 {
		t.Fatalf("realm --check of the same: %d %s", code, errOut)
	}
	if code, _, errOut := auth(t, "realm", "--tenant", "other", "--check", file, "../../src"); code != 1 || !strings.Contains(errOut, "the model changed the realm") {
		t.Fatalf("realm --check of another: %d %s", code, errOut)
	}
	if code, _, _ := auth(t, "realm", "--check", filepath.Join(t.TempDir(), "none.json"), "../../src"); code != 1 {
		t.Fatal("realm --check of no file")
	}
	bad := t.TempDir()
	_ = os.WriteFile(filepath.Join(bad, "m.rr"), []byte("aggregate X\n  id nothing\n"), 0o644)
	if code, _, errOut := auth(t, "realm", bad); code != 1 || errOut == "" {
		t.Fatalf("a model with errors: %d %s", code, errOut)
	}
}

// TestApplySeed: apply creates the realm in Keycloak, then brings it to the
// model; seed adds the portal's people with their ids once.
func TestApplySeed(t *testing.T) {
	kc := keycloaktest.New(t).URL
	t.Setenv("KEYCLOAK_ADMIN_PASSWORD", "admin")
	t.Setenv("REASONR_SYSTEMS_SECRET", "systems")
	if code, out, errOut := auth(t, "apply", "--keycloak", kc, "--tenant", "acme", "../../src"); code != 0 || out != "realm acme created\n" {
		t.Fatalf("apply: %d %q %s", code, out, errOut)
	}
	if code, out, _ := auth(t, "apply", "--keycloak", kc, "--tenant", "acme", "../../src"); code != 0 || out != "realm acme updated\n" {
		t.Fatalf("apply again: %d %q", code, out)
	}
	engine := portal(t)
	if code, out, errOut := auth(t, "seed", "--keycloak", kc, "--engine", engine, "--tenant", "acme", "--password", "pw", "../../src"); code != 0 ||
		!strings.Contains(out, "users added of 2 people, password \"pw\"") {
		t.Fatalf("seed: %d %q %s", code, out, errOut)
	}
	if code, out, _ := auth(t, "seed", "--keycloak", kc, "--engine", engine, "--tenant", "acme", "../../src"); code != 0 || !strings.Contains(out, "0 users added of 2 people") {
		t.Fatalf("seed again: %d %q", code, out)
	}
	t.Setenv("KEYCLOAK_ADMIN_PASSWORD", "wrong")
	if code, _, errOut := auth(t, "apply", "--keycloak", kc, "--tenant", "acme", "../../src"); code != 1 || !strings.Contains(errOut, "the administrator's sign-in") {
		t.Fatalf("apply with a wrong password: %d %s", code, errOut)
	}
	if code, _, _ := auth(t, "seed", "--keycloak", kc, "--engine", "http://127.0.0.1:1", "../../src"); code != 1 {
		t.Fatal("seed without the engine")
	}
}

// TestRefused: a command without Keycloak's address, serve without a way
// to answer the engine, an unknown command or flag.
func TestRefused(t *testing.T) {
	t.Setenv("REASONR_SYSTEMS_SECRET", "")
	t.Setenv("REASONR_INTEGRATIONS_SECRET", "")
	for _, c := range []struct {
		args []string
		code int
		want string
	}{
		{nil, 2, "usage: reasonr-auth"},
		{[]string{"fly"}, 2, "usage: reasonr-auth"},
		{[]string{"realm", "--nope"}, 2, "nope"},
		{[]string{"apply", "../../src"}, 2, "--keycloak is needed"},
		{[]string{"seed", "../../src"}, 2, "--keycloak is needed"},
		{[]string{"serve"}, 2, "--keycloak is needed"},
		{[]string{"serve", "--keycloak", "http://kc"}, 2, "serve answers the engine as the service account"},
	} {
		if code, _, errOut := auth(t, c.args...); code != c.code || !strings.Contains(errOut, c.want) {
			t.Errorf("reasonr-auth %v: %d %q", c.args, code, errOut)
		}
	}
	// serve on an address taken: it says so
	if code, _, errOut := auth(t, "serve", "--keycloak", "http://kc", "--test-auth", "--listen", "256.0.0.1:1"); code != 1 || errOut == "" {
		t.Fatalf("serve on a bad address: %d %s", code, errOut)
	}
}
