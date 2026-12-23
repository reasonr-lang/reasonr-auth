package identity_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/reasonr-lang/reasonr-auth/identity"
	"github.com/reasonr-lang/reasonr-auth/keycloak"
	reasonr "github.com/reasonr-lang/reasonr-compiler"
)

// engine is the engine's side of the integration: its JWKS, the tokens it
// signs for Identity, and the answers the service sends its API.
type engine struct {
	t   *testing.T
	key *ecdsa.PrivateKey
	srv *httptest.Server

	mu      sync.Mutex
	answers []string // path, then the Authorization
	status  []int    // the next answers' statuses, then 200
}

func newEngine(t *testing.T) *engine {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	e := &engine{t: t, key: k}
	e.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/jwks.json" {
			enc := base64.RawURLEncoding.EncodeToString
			fmt.Fprintf(w, `{"keys":[{"kty":"RSA","kid":"other"},{"kty":"EC","crv":"P-256","kid":"k1","x":%q,"y":%q}]}`,
				enc(k.X.FillBytes(make([]byte, 32))), enc(k.Y.FillBytes(make([]byte, 32))))
			return
		}
		e.mu.Lock()
		defer e.mu.Unlock()
		e.answers = append(e.answers, r.URL.Path, r.Header.Get("Authorization"))
		if len(e.status) > 0 {
			code := e.status[0]
			e.status = e.status[1:]
			http.Error(w, "no", code)
		}
	}))
	t.Cleanup(e.srv.Close)
	return e
}

// token is the engine's JWT of a request: ES256 by its key kid.
func (e *engine) token(kid string, claims map[string]any) string {
	enc := base64.RawURLEncoding.EncodeToString
	h, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": kid})
	c, _ := json.Marshal(claims)
	signed := enc(h) + "." + enc(c)
	digest := sha256.Sum256([]byte(signed))
	r, s, err := ecdsa.Sign(rand.Reader, e.key, digest[:])
	if err != nil {
		e.t.Fatal(err)
	}
	return signed + "." + enc(append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...))
}

func (e *engine) got() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.answers...)
}

// TestServer: the integration service runs a request the engine signed
// for Identity in the request's tenant, once by its key; the answer goes
// to the engine's API from role identity; a token not the engine's, not
// for Identity, expired, or of another tenant or key is refused.
func TestServer(t *testing.T) {
	each(t, func(t *testing.T, k *keycloak.Admin, mail string) {
		ctx := context.Background()
		m, err := reasonr.Build("../src", reasonr.Options{})
		if err != nil {
			t.Fatal(err)
		}
		realm := "srv" + strings.ReplaceAll(id()[:8], "-", "")
		t.Cleanup(func() { _ = k.Delete(context.Background(), realm) })
		if _, err := k.Apply(ctx, keycloak.Generate(m, keycloak.Options{Tenant: realm, Engine: "http://localhost:8080", SMTP: "mailpit:1025", From: "auth@example.com"})); err != nil {
			t.Fatal(err)
		}
		eng := newEngine(t)
		srv := &identity.Server{Service: &identity.Service{Admin: k, Engine: "http://localhost:8080"}, Engine: eng.srv.URL, Token: identity.TestToken}
		front := httptest.NewServer(srv)
		defer front.Close()

		send := func(request, tenant, key, token, body string) (int, string) {
			t.Helper()
			req, _ := http.NewRequest("POST", front.URL+"/requests/Identity/"+request, strings.NewReader(body))
			req.Header.Set("X-Reasonr-Tenant", tenant)
			req.Header.Set("Idempotency-Key", key)
			req.Header.Set("Authorization", "Bearer "+token)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			b, _ := io.ReadAll(resp.Body)
			return resp.StatusCode, string(b)
		}
		claims := func(tenant, key string) map[string]any {
			return map[string]any{"aud": "Identity", "tenant": tenant, "jti": key, "exp": time.Now().Add(time.Minute).Unix()}
		}
		first, other := id(), id()
		email := "ann." + realm + "@example.com"
		invite := func(user string) string {
			return `{"userId":"` + user + `","email":"` + email + `","name":"Ann Lee","appName":"Account"}`
		}
		if code, body := send("invite", realm, "k1", eng.token("k1", claims(realm, "k1")), invite(first)); code != 200 {
			t.Fatalf("an invitation: %d %s", code, body)
		}
		if u, err := k.GetUser(ctx, realm, first); err != nil || u == nil || u.Email != email {
			t.Fatalf("the invited account: %+v %v", u, err)
		}
		// Someone else's email: answered InviteFailed, from role identity.
		if code, body := send("invite", realm, "k2", eng.token("k1", claims(realm, "k2")), invite(other)); code != 200 {
			t.Fatalf("an invitation of a taken email: %d %s", code, body)
		}
		for deadline := time.Now().Add(5 * time.Second); len(eng.got()) < 2; time.Sleep(20 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("no answer to the engine")
			}
		}
		if got := eng.got(); got[0] != "/api/Auth.User/"+other+"/InviteFailed" || got[1] != "Test role=identity, tenant="+realm {
			t.Fatalf("the answer: %v", got)
		}
		// The same key again: not run again.
		if code, _ := send("remove", realm, "k1", eng.token("k1", claims(realm, "k1")), `{"userId":"`+first+`"}`); code != 200 {
			t.Fatalf("a repeat: %d", code)
		}
		if u, _ := k.GetUser(ctx, realm, first); u == nil {
			t.Fatal("a repeated key ran its request again")
		}
		// A request that fails is 502: the engine's queue retries it.
		if code, _ := send("invite", realm, "k3", eng.token("k1", claims(realm, "k3")), `{}`); code != http.StatusBadGateway {
			t.Fatalf("a request without its arguments: %d", code)
		}

		expired := claims(realm, "k4")
		expired["exp"] = time.Now().Add(-time.Minute).Unix()
		elsewhere := claims(realm, "k4")
		elsewhere["aud"] = "Payments"
		for name, token := range map[string]string{
			"not a JWT":         "abc",
			"another kid":       eng.token("k9", claims(realm, "k4")),
			"expired":           eng.token("k1", expired),
			"for another":       eng.token("k1", elsewhere),
			"another tenant":    eng.token("k1", claims("acme", "k4")),
			"another key":       eng.token("k1", claims(realm, "k5")),
			"a bad signature":   eng.token("k1", claims(realm, "k4"))[:20] + "x.y.z",
			"another algorithm": base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256"}`)) + ".e30.x",
		} {
			if code, _ := send("disable", realm, "k4", token, `{"userId":"`+first+`"}`); code != http.StatusUnauthorized {
				t.Errorf("%s: %d", name, code)
			}
		}
		for path, want := range map[string]int{"/healthz": 200, "/nowhere": 404} {
			resp, err := http.Get(front.URL + path)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != want {
				t.Errorf("%s: %d", path, resp.StatusCode)
			}
		}
	})
}

// TestAnswers: an answer the engine fails is sent again, one it refuses is
// an error; the secret's token is an HS256 JWT for every tenant with role
// identity.
func TestAnswers(t *testing.T) {
	eng := newEngine(t)
	srv := &identity.Server{Engine: eng.srv.URL, Token: identity.SecretToken([]byte("shared"))}
	eng.status = []int{http.StatusServiceUnavailable}
	if err := srv.Answer(context.Background(), "acme", &identity.Answer{Path: "/api/Auth.User/u1/Deleted"}); err != nil {
		t.Fatalf("an answer after a fault: %v", err)
	}
	got := eng.got()
	if len(got) != 4 || !strings.HasPrefix(got[1], "Bearer ") {
		t.Fatalf("the answers: %v", got)
	}
	parts := strings.Split(strings.TrimPrefix(got[1], "Bearer "), ".")
	b, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var c struct {
		Tid   string
		Roles []string
	}
	if json.Unmarshal(b, &c) != nil || c.Tid != "*" || len(c.Roles) != 1 || c.Roles[0] != "identity" {
		t.Fatalf("the secret's token: %s", b)
	}
	eng.status = []int{http.StatusBadRequest}
	if err := srv.Answer(context.Background(), "acme", &identity.Answer{Path: "/api/Auth.User/u1/Deleted"}); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("a refused answer: %v", err)
	}
}
