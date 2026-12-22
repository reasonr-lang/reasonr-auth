package keycloak

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	reasonr "github.com/reasonr-lang/reasonr-compiler"
)

// Machines (plan 0035, K5): an external system answers the engine with a
// token of its service account in the tenant's realm (client credentials),
// and agents sign in through the public client mcp.

// SystemRoles are the roles external systems answer with (external(role) System).
func SystemRoles(s *reasonr.Schema) []string {
	var out []string
	for i := range s.Types {
		if t := &s.Types[i]; t.Kind == reasonr.TypeExternal && t.Role != "" && !slices.Contains(out, t.Role) {
			out = append(out, t.Role)
		}
	}
	slices.Sort(out)
	return out
}

// SystemClient is the client id of an external system's service account.
func SystemClient(role string) string { return "system-" + role }

// SystemSecret is the secret of an external system's client in a realm:
// derived from one master secret, so an integration service of every
// tenant keeps one secret, and each realm's differs.
func SystemSecret(master []byte, realm, role string) string {
	m := hmac.New(sha256.New, master)
	m.Write([]byte(realm + "/" + role))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// systems adds the external systems' roles and service-account clients,
// and the agents' client.
func systems(r *Realm, s *reasonr.Schema, o Options) {
	for _, role := range SystemRoles(s) {
		r.Roles.Realm = append(r.Roles.Realm, Role{Name: role, Description: "An external system's role: its service account has it"})
		if len(o.SystemSecret) == 0 {
			continue
		}
		r.Clients = append(r.Clients, Client{
			ClientID: SystemClient(role), Name: "The external system of role " + role, Enabled: true, Protocol: "openid-connect",
			ClientAuthenticatorType: "client-secret", Secret: SystemSecret(o.SystemSecret, r.Realm, role),
			ServiceAccountsEnabled: true, RedirectURIs: []string{}, WebOrigins: []string{},
			Attributes:      map[string]string{},
			ProtocolMappers: []Mapper{rolesMapper()},
			// Keycloak's, and service_account: its client_id claim tells
			// the engine a machine. Keycloak adds it to an account it
			// makes itself, not to one the realm names.
			DefaultClientScopes: []string{"web-origins", "acr", "profile", "roles", "basic", "email", "service_account"},
		})
		// The account and its role, for a realm imported whole: an
		// import of the client alone makes the account without the role.
		r.Users = append(r.Users, User{Username: "service-account-" + SystemClient(role), Enabled: true,
			ServiceAccountClientID: SystemClient(role), RealmRoles: []string{role}})
	}
	if o.Agents {
		r.Clients = append(r.Clients, Client{
			ClientID: "mcp", Name: "AI agents (MCP)", Enabled: true, Protocol: "openid-connect", PublicClient: true,
			StandardFlowEnabled: true,
			// Agents on the person's machine listen on a loopback port.
			RedirectURIs: []string{"http://localhost/*", "http://127.0.0.1/*"}, WebOrigins: []string{},
			Attributes:      map[string]string{"pkce.code.challenge.method": "S256"},
			ProtocolMappers: []Mapper{rolesMapper()},
		})
	}
}

// grantSystemRoles gives each external system's service account its role
// in an existing realm: a partial import of a client makes its account but
// gives it no role.
func (k *Admin) grantSystemRoles(ctx context.Context, r *Realm) error {
	realm := "/" + url.PathEscape(r.Realm)
	for _, c := range r.Clients {
		role, ok := strings.CutPrefix(c.ClientID, "system-")
		if !ok || !c.ServiceAccountsEnabled {
			continue
		}
		var cs []struct{ ID string }
		if _, err := k.do(ctx, http.MethodGet, realm+"/clients?"+url.Values{"clientId": {c.ClientID}}.Encode(), nil, &cs); err != nil || len(cs) == 0 {
			return fmt.Errorf("keycloak: client %s: %v", c.ClientID, err)
		}
		var user struct{ ID string }
		if _, err := k.do(ctx, http.MethodGet, realm+"/clients/"+cs[0].ID+"/service-account-user", nil, &user); err != nil {
			return err
		}
		var rr json.RawMessage
		if _, err := k.do(ctx, http.MethodGet, realm+"/roles/"+url.PathEscape(role), nil, &rr); err != nil {
			return err
		}
		if _, err := k.do(ctx, http.MethodPost, realm+"/users/"+user.ID+"/role-mappings/realm", []json.RawMessage{rr}, nil); err != nil {
			return err
		}
	}
	return nil
}

// ClientCredentials is an external system's token source: the token of
// its service account in each tenant's realm, cached until near its end.
type ClientCredentials struct {
	Keycloak string // Keycloak's address
	Role     string // the system's role: the client is system-<role>
	Master   []byte // the master secret (SystemSecret)
	Client   *http.Client

	mu     sync.Mutex
	tokens map[string]cachedToken
}

type cachedToken struct {
	token string
	until time.Time
}

// Token is the realm's token (the tenant's), as "Bearer …".
func (c *ClientCredentials) Token(ctx context.Context, tenant string) (string, error) {
	c.mu.Lock()
	if t, ok := c.tokens[tenant]; ok && time.Now().Before(t.until) {
		c.mu.Unlock()
		return "Bearer " + t.token, nil
	}
	c.mu.Unlock()
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {SystemClient(c.Role)},
		"client_secret": {SystemSecret(c.Master, tenant, c.Role)}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimSuffix(c.Keycloak, "/")+"/realms/"+url.PathEscape(tenant)+"/protocol/openid-connect/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	hc := c.Client
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return "", fmt.Errorf("keycloak: %w", err)
	}
	defer resp.Body.Close()
	var t struct {
		Access  string `json:"access_token"`
		Expires int    `json:"expires_in"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(&t) != nil || t.Access == "" {
		return "", fmt.Errorf("keycloak: the service account %s of realm %s: HTTP %d", SystemClient(c.Role), tenant, resp.StatusCode)
	}
	c.mu.Lock()
	if c.tokens == nil {
		c.tokens = map[string]cachedToken{}
	}
	c.tokens[tenant] = cachedToken{token: t.Access, until: time.Now().Add(time.Duration(max(t.Expires-30, 10)) * time.Second)}
	c.mu.Unlock()
	return "Bearer " + t.Access, nil
}
