package keycloak

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// Admin is Keycloak's Admin API, signed in as an administrator of the
// master realm (admin-cli).
type Admin struct {
	URL      string // Keycloak's address
	User     string
	Password string
	Client   *http.Client // nil — http.DefaultClient

	mu    sync.Mutex
	token string
}

func (k *Admin) client() *http.Client {
	if k.Client != nil {
		return k.Client
	}
	return http.DefaultClient
}

func (k *Admin) base() string { return strings.TrimSuffix(k.URL, "/") }

// signIn gets the administrator's token.
func (k *Admin) signIn(ctx context.Context) error {
	form := url.Values{"grant_type": {"password"}, "client_id": {"admin-cli"}, "username": {k.User}, "password": {k.Password}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, k.base()+"/realms/master/protocol/openid-connect/token", strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := k.client().Do(req)
	if err != nil {
		return fmt.Errorf("keycloak: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("keycloak: the administrator's sign-in: HTTP %d %s", resp.StatusCode, body)
	}
	var t struct {
		Access string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &t); err != nil {
		return err
	}
	k.mu.Lock()
	k.token = t.Access
	k.mu.Unlock()
	return nil
}

// do calls the Admin API: a 2xx answer is decoded into out (if any). An
// administrator's token lives a minute, and holds the roles of the realms
// there were when it was issued: one refused (401, or 403 for a realm made
// after it) signs in again, once.
func (k *Admin) do(ctx context.Context, method, path string, in, out any) (int, error) {
	code, err := k.call(ctx, method, path, in, out)
	if code == http.StatusUnauthorized || code == http.StatusForbidden {
		k.mu.Lock()
		k.token = ""
		k.mu.Unlock()
		code, err = k.call(ctx, method, path, in, out)
	}
	return code, err
}

func (k *Admin) call(ctx context.Context, method, path string, in, out any) (int, error) {
	k.mu.Lock()
	token := k.token
	k.mu.Unlock()
	if token == "" {
		if err := k.signIn(ctx); err != nil {
			return 0, err
		}
		k.mu.Lock()
		token = k.token
		k.mu.Unlock()
	}
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return 0, err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, k.base()+"/admin/realms"+path, body)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := k.client().Do(req)
	if err != nil {
		return 0, fmt.Errorf("keycloak: %w", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode/100 != 2 {
		return resp.StatusCode, fmt.Errorf("keycloak: %s %s: HTTP %d %s", method, path, resp.StatusCode, bytes.TrimSpace(data))
	}
	if out != nil && len(data) > 0 {
		return resp.StatusCode, json.Unmarshal(data, out)
	}
	return resp.StatusCode, nil
}

// Apply creates the realm, or brings an existing one to r: its settings,
// and its roles and clients overwritten by r's (partial import), the
// service accounts' roles and the user profile. Users and anything r does
// not name stay.
func (k *Admin) Apply(ctx context.Context, r *Realm) (created bool, err error) {
	code, err := k.do(ctx, http.MethodGet, "/"+url.PathEscape(r.Realm), nil, nil)
	switch {
	case code == http.StatusNotFound:
		if _, err = k.do(ctx, http.MethodPost, "", r, nil); err != nil {
			return false, err
		}
		created = true
	case err != nil:
		return false, err
	default:
		// Flows are made with the realm: a partial import does not take them.
		if len(r.AuthenticationFlows) > 0 {
			var flows []struct{ Alias string }
			if _, err := k.do(ctx, http.MethodGet, "/"+url.PathEscape(r.Realm)+"/authentication/flows", nil, &flows); err != nil {
				return false, err
			}
			for _, f := range r.AuthenticationFlows {
				if f.TopLevel && !slices.ContainsFunc(flows, func(x struct{ Alias string }) bool { return x.Alias == f.Alias }) {
					return false, fmt.Errorf("keycloak: realm %s has no flow %q: it predates the phone sign-in; make it again, or apply the realm with keycloak-config-cli", r.Realm, f.Alias)
				}
			}
		}
		settings := *r
		settings.Roles, settings.Clients, settings.Users, settings.Components = nil, nil, nil, nil
		settings.IdentityProviders, settings.IdentityProviderMappers, settings.AuthenticationFlows, settings.AuthenticatorConfig = nil, nil, nil, nil
		if _, err := k.do(ctx, http.MethodPut, "/"+url.PathEscape(r.Realm), settings, nil); err != nil {
			return false, err
		}
		if _, err = k.do(ctx, http.MethodPost, "/"+url.PathEscape(r.Realm)+"/partialImport",
			map[string]any{"ifResourceExists": "OVERWRITE", "roles": r.Roles, "clients": r.Clients,
				"identityProviders": r.IdentityProviders, "identityProviderMappers": r.IdentityProviderMappers}, nil); err != nil {
			return false, err
		}
		if err := k.grantSystemRoles(ctx, r); err != nil {
			return false, err
		}
		return false, k.profile(ctx, r.Realm)
	}
	return created, nil
}

// profile sets the realm's user profile: a person may have only a phone
// (riders and drivers sign in by it), so email and names are not required
// and Keycloak never stops a sign-in to ask for them; attributes the
// profile does not declare (phone_number) are kept, for administrators.
func (k *Admin) profile(ctx context.Context, realm string) error {
	var up map[string]any
	path := "/" + url.PathEscape(realm) + "/users/profile"
	if _, err := k.do(ctx, http.MethodGet, path, nil, &up); err != nil {
		return err
	}
	attrs, _ := up["attributes"].([]any)
	for _, a := range attrs {
		if m, ok := a.(map[string]any); ok && m["name"] != "username" {
			delete(m, "required")
		}
	}
	up["unmanagedAttributePolicy"] = "ADMIN_EDIT"
	_, err := k.do(ctx, http.MethodPut, path, up, nil)
	return err
}

// AddUsers adds users with their ids; users already there stay as they are.
func (k *Admin) AddUsers(ctx context.Context, realm string, users []User) (added int, err error) {
	var res struct {
		Added int `json:"added"`
	}
	_, err = k.do(ctx, http.MethodPost, "/"+url.PathEscape(realm)+"/partialImport",
		map[string]any{"ifResourceExists": "SKIP", "users": users}, &res)
	return res.Added, err
}

// Delete deletes a realm: an ephemeral tenant of a test.
func (k *Admin) Delete(ctx context.Context, realm string) error {
	code, err := k.do(ctx, http.MethodDelete, "/"+url.PathEscape(realm), nil, nil)
	if code == http.StatusNotFound {
		return nil
	}
	return err
}

// Clients lists the realm's client ids.
func (k *Admin) Clients(ctx context.Context, realm string) ([]string, error) {
	var cs []struct {
		ClientID string `json:"clientId"`
	}
	if _, err := k.do(ctx, http.MethodGet, "/"+url.PathEscape(realm)+"/clients", nil, &cs); err != nil {
		return nil, err
	}
	out := make([]string, len(cs))
	for i, c := range cs {
		out[i] = c.ClientID
	}
	return out, nil
}

// ErrEmailTaken: the email of an invitation is another user's.
var ErrEmailTaken = errors.New("the email is someone else's")

// Invite makes the account of a person invited by email, with the id the
// model chose, and sends Keycloak's email: verify the email, set a
// password; its link leads back to redirect through the app's client.
// An account with the id already there is invited again.
func (k *Admin) Invite(ctx context.Context, realm, id, email, name, client, redirect string) error {
	u := User{ID: id, Username: strings.ToLower(email), Email: strings.ToLower(email), Enabled: true}
	u.FirstName, u.LastName, _ = strings.Cut(name, " ")
	var res struct {
		Results []struct{ Action, ID string }
	}
	code, err := k.do(ctx, http.MethodPost, "/"+url.PathEscape(realm)+"/partialImport",
		map[string]any{"ifResourceExists": "SKIP", "users": []User{u}}, &res)
	if code == http.StatusConflict {
		return ErrEmailTaken
	}
	if err != nil {
		return err
	}
	// A user of the username is there already: the same person invited
	// again, or someone else with the email.
	for _, r := range res.Results {
		if r.Action == "SKIPPED" && r.ID != id {
			return ErrEmailTaken
		}
	}
	q := url.Values{"client_id": {client}, "redirect_uri": {redirect}, "lifespan": {"604800"}}
	_, err = k.do(ctx, http.MethodPut, "/"+url.PathEscape(realm)+"/users/"+url.PathEscape(id)+"/execute-actions-email?"+q.Encode(),
		[]string{"VERIFY_EMAIL", "UPDATE_PASSWORD"}, nil)
	return err
}

// SetEnabled lets the person sign in or not; a disabled one's sessions end.
func (k *Admin) SetEnabled(ctx context.Context, realm, id string, on bool) error {
	if _, err := k.do(ctx, http.MethodPut, "/"+url.PathEscape(realm)+"/users/"+url.PathEscape(id), map[string]any{"enabled": on}, nil); err != nil {
		return err
	}
	if on {
		return nil
	}
	return k.SignOut(ctx, realm, id)
}

// SignOut ends every session of the person.
func (k *Admin) SignOut(ctx context.Context, realm, id string) error {
	_, err := k.do(ctx, http.MethodPost, "/"+url.PathEscape(realm)+"/users/"+url.PathEscape(id)+"/logout", nil, nil)
	return err
}

// DeleteUser deletes the person's account; one already gone is fine.
func (k *Admin) DeleteUser(ctx context.Context, realm, id string) error {
	code, err := k.do(ctx, http.MethodDelete, "/"+url.PathEscape(realm)+"/users/"+url.PathEscape(id), nil, nil)
	if code == http.StatusNotFound {
		return nil
	}
	return err
}

// UserState is what the Admin API says of a person.
type UserState struct {
	ID              string   `json:"id"`
	Username        string   `json:"username"`
	Email           string   `json:"email"`
	Enabled         bool     `json:"enabled"`
	RequiredActions []string `json:"requiredActions"`
}

// GetUser reads a person's account; nil — there is none.
func (k *Admin) GetUser(ctx context.Context, realm, id string) (*UserState, error) {
	var u UserState
	code, err := k.do(ctx, http.MethodGet, "/"+url.PathEscape(realm)+"/users/"+url.PathEscape(id), nil, &u)
	if code == http.StatusNotFound {
		return nil, nil
	}
	return &u, err
}

// Realms lists the realms but master: the tenants.
func (k *Admin) Realms(ctx context.Context) ([]string, error) {
	var rs []struct {
		Realm string `json:"realm"`
	}
	if _, err := k.do(ctx, http.MethodGet, "", nil, &rs); err != nil {
		return nil, err
	}
	var out []string
	for _, r := range rs {
		if r.Realm != "master" {
			out = append(out, r.Realm)
		}
	}
	return out, nil
}

// AdminEvent is an administrator's change in a realm.
type AdminEvent struct {
	ID            string `json:"id"`
	Time          int64  `json:"time"` // milliseconds
	OperationType string `json:"operationType"`
	ResourceType  string `json:"resourceType"`
	ResourcePath  string `json:"resourcePath"`
}

// UserDeletions are the users deleted in a realm since the moment given,
// oldest first (admin events: adminEventsEnabled).
func (k *Admin) UserDeletions(ctx context.Context, realm string, since time.Time) ([]AdminEvent, error) {
	q := url.Values{"operationTypes": {"DELETE"}, "resourceTypes": {"USER"}, "dateFrom": {since.UTC().Format("2006-01-02")}, "max": {"500"}}
	var es []AdminEvent
	if _, err := k.do(ctx, http.MethodGet, "/"+url.PathEscape(realm)+"/admin-events?"+q.Encode(), nil, &es); err != nil {
		return nil, err
	}
	var out []AdminEvent
	for _, e := range es {
		if e.Time >= since.UnixMilli() && strings.HasPrefix(e.ResourcePath, "users/") {
			out = append(out, e)
		}
	}
	slices.SortFunc(out, func(a, b AdminEvent) int { return cmp.Compare(a.Time, b.Time) })
	return out, nil
}
