package keycloak

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// TestTokenOfANewRealm: Keycloak refuses (403) a realm made after the
// administrator's token was issued; the client signs in again, once, and
// the new token is taken.
func TestTokenOfANewRealm(t *testing.T) {
	var signIns atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/token") {
			n := signIns.Add(1)
			w.Write([]byte(`{"access_token":"t` + string(rune('0'+n)) + `"}`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer t2" {
			http.Error(w, `{"error":"HTTP 403 Forbidden"}`, http.StatusForbidden)
			return
		}
		w.Write([]byte(`[]`))
	}))
	defer srv.Close()
	k := &Admin{URL: srv.URL, User: "admin", Password: "admin"}
	var out []any
	if code, err := k.do(context.Background(), http.MethodGet, "/new/admin-events", nil, &out); err != nil || code != 200 {
		t.Fatalf("%d %v", code, err)
	}
	if signIns.Load() != 2 {
		t.Errorf("signed in %d times, want 2", signIns.Load())
	}
}
