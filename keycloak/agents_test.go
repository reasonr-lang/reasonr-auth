package keycloak_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/reasonr-lang/reasonr-auth/keycloak"
	reasonr "github.com/reasonr-lang/reasonr-compiler"
)

// TestAgents: an AI agent signs in to the engine's MCP server as a person
// does by the MCP authorization: the engine refuses it with the protected
// resource metadata, which names the tenant's realm; the agent takes the
// realm's metadata (RFC 8414), signs the person in through the public
// client mcp (the authorization code with PKCE, a loopback redirect on any
// port) and calls the tools with the person's roles. It needs reasonrd
// (REASONRD, else on PATH).
func TestAgents(t *testing.T) {
	k := realAdmin(t)
	bin := os.Getenv("REASONRD")
	if bin == "" {
		var err error
		if bin, err = exec.LookPath("reasonrd"); err != nil {
			t.Skip("no reasonrd")
		}
	}
	ctx := context.Background()
	m, err := reasonr.Build("../src", reasonr.Options{})
	if err != nil {
		t.Fatal(err)
	}
	realm := ephemeral(t, k)
	if _, err := k.Apply(ctx, keycloak.Generate(m, keycloak.Options{Tenant: realm, Engine: "http://localhost:8080", Agents: true})); err != nil {
		t.Fatal(err)
	}
	if _, err := k.AddUsers(ctx, realm, keycloak.Seed(nil, []string{"authAdmin"}, "demo")); err != nil {
		t.Fatal(err)
	}
	engine := startEngine(t, bin, strings.TrimSuffix(k.URL, "/")+"/realms/"+realm)

	// The engine refuses an agent without a token, from initialize on.
	init := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`
	resp := post(t, engine+"/mcp", "", init, nil)
	meta := regexp.MustCompile(`resource_metadata="([^"]+)"`).FindStringSubmatch(resp.Header.Get("WWW-Authenticate"))
	if resp.StatusCode != http.StatusUnauthorized || meta == nil {
		t.Fatalf("initialize without a token: %d %v", resp.StatusCode, resp.Header)
	}
	var resource struct {
		Resource string   `json:"resource"`
		Servers  []string `json:"authorization_servers"`
	}
	getJSON(t, meta[1], &resource)
	if resource.Resource != engine+"/mcp" || len(resource.Servers) != 1 {
		t.Fatalf("the resource metadata: %+v", resource)
	}
	as, _ := url.Parse(resource.Servers[0])
	var server struct {
		Authorize string `json:"authorization_endpoint"`
		Token     string `json:"token_endpoint"`
	}
	getJSON(t, as.Scheme+"://"+as.Host+"/.well-known/oauth-authorization-server"+as.Path, &server)

	// The person signs in on the realm's page; the agent listens on a
	// loopback port of its own.
	verifier := base64.RawURLEncoding.EncodeToString(random(32))
	sum := sha256.Sum256([]byte(verifier))
	redirect := "http://127.0.0.1:53682/callback"
	code := signIn(t, server.Authorize+"?"+url.Values{
		"client_id": {"mcp"}, "response_type": {"code"}, "redirect_uri": {redirect}, "scope": {"openid"},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
		"state": {"s1"}, "resource": {resource.Resource},
	}.Encode(), "authadmin", "demo")
	var token struct {
		Access string `json:"access_token"`
	}
	form := url.Values{"grant_type": {"authorization_code"}, "client_id": {"mcp"}, "code": {code},
		"redirect_uri": {redirect}, "code_verifier": {verifier}, "resource": {resource.Resource}}
	resp = post(t, server.Token, "", form.Encode(), map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	if err := json.NewDecoder(resp.Body).Decode(&token); err != nil || token.Access == "" {
		t.Fatalf("the token: %d %v", resp.StatusCode, err)
	}

	// The agent works with the person's roles.
	bearer := "Bearer " + token.Access
	if resp = post(t, engine+"/mcp", bearer, init, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("initialize: %d", resp.StatusCode)
	}
	session := map[string]string{"Mcp-Session-Id": resp.Header.Get("Mcp-Session-Id")}
	var list struct {
		Result struct {
			Tools []struct{ Name string } `json:"tools"`
		} `json:"result"`
	}
	resp = post(t, engine+"/mcp", bearer, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, session)
	_ = json.NewDecoder(resp.Body).Decode(&list)
	var names []string
	for _, tool := range list.Result.Tools {
		names = append(names, tool.Name)
	}
	if !strings.Contains(strings.Join(names, " "), "Auth.User.People") {
		t.Fatalf("the administrator's tools: %v", names)
	}
	var call struct {
		Result struct {
			IsError bool            `json:"isError"`
			Content json.RawMessage `json:"structuredContent"`
		} `json:"result"`
	}
	resp = post(t, engine+"/mcp", bearer, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"Auth.User.People","arguments":{"pageReq":{"size":10}}}}`, session)
	body, _ := io.ReadAll(resp.Body)
	if json.Unmarshal(body, &call) != nil || call.Result.IsError || !bytes.Contains(call.Result.Content, []byte(`"result"`)) {
		t.Fatalf("People: %s", body)
	}
}

// startEngine starts reasonrd dev on the module's model with the realm as
// the issuer, and waits for it.
func startEngine(t *testing.T, bin, issuer string) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	cfg := filepath.Join(t.TempDir(), "engine.yaml")
	text := fmt.Sprintf("stores:\n  main: { type: memory }\nauth:\n  - type: oidc\n    issuer: %s\n    actor: { type: Auth.User }\ningress:\n  - type: http\n    listen: %s\n", issuer, addr)
	if err := os.WriteFile(cfg, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	cmd := exec.Command(bin, "dev", "--config", cfg, "src")
	cmd.Dir, cmd.Stdout, cmd.Stderr = "..", &log, &log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Signal(os.Interrupt)
		_ = cmd.Wait()
		if t.Failed() {
			t.Logf("reasonrd:\n%s", log.String())
		}
	})
	engine := "http://" + addr
	for deadline := time.Now().Add(60 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		if resp, err := http.Get(engine + "/readyz"); err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return engine
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("reasonrd did not start:\n%s", log.String())
		}
	}
}

// signIn opens the authorization address, fills the realm's sign-in form
// and returns the code of the redirect.
func signIn(t *testing.T, authorize, username, password string) string {
	cookies := map[string]string{}
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	do := func(req *http.Request) *http.Response {
		for k, v := range cookies {
			req.AddCookie(&http.Cookie{Name: k, Value: v})
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		for _, ck := range resp.Cookies() {
			cookies[ck.Name] = ck.Value
		}
		return resp
	}
	req, _ := http.NewRequest(http.MethodGet, authorize, nil)
	resp := do(req)
	page, _ := io.ReadAll(resp.Body)
	action := regexp.MustCompile(`action="([^"]+)"`).FindSubmatch(page)
	if action == nil {
		t.Fatalf("no sign-in form: %d %s", resp.StatusCode, page)
	}
	req, _ = http.NewRequest(http.MethodPost, html.UnescapeString(string(action[1])),
		strings.NewReader(url.Values{"username": {username}, "password": {password}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp = do(req)
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusFound || loc == nil || loc.Query().Get("code") == "" {
		t.Fatalf("the sign-in: %d %v", resp.StatusCode, resp.Header)
	}
	return loc.Query().Get("code")
}

func post(t *testing.T, u, auth, body string, headers map[string]string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, u, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func getJSON(t *testing.T, u string, out any) {
	t.Helper()
	resp, err := http.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(out) != nil {
		t.Fatalf("%s: HTTP %d", u, resp.StatusCode)
	}
}

func random(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}
