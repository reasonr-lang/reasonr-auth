// Package keycloaktest is a Keycloak in the test's process: the part of
// its Admin REST API and of its token endpoint the module uses — realms,
// their partial import, clients and their service accounts, realm roles,
// users, the user profile, the administrators' events, a client's
// credentials grant. The module's tests run on it without a Keycloak; on
// the real one (REASONR_KEYCLOAK) they check the same.
package keycloaktest

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Fake is the Keycloak; its administrator is admin, the password admin.
type Fake struct {
	URL string

	mu     sync.Mutex
	realms map[string]*realm
	order  []string
	ids    int
}

type realm struct {
	settings map[string]any
	clients  []*client
	roles    []string
	users    map[string]*user // by id
	flows    []string
	profile  map[string]any
	events   []map[string]any
}

type client struct {
	id      string
	rep     map[string]any
	account string // the service account's user id
}

type user struct {
	rep   map[string]any
	roles []string
}

// New starts the Keycloak for the test; it stops with it.
func New(t testing.TB) *Fake {
	f := &Fake{realms: map[string]*realm{}}
	f.realms["master"] = &realm{settings: map[string]any{"realm": "master"}, users: map[string]*user{}}
	f.order = []string{"master"}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	f.URL = srv.URL
	return f
}

func (f *Fake) newID() string {
	f.ids++
	return fmt.Sprintf("00000000-0000-4000-8000-%012d", f.ids)
}

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	if v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

func (f *Fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	switch {
	case len(parts) == 5 && parts[0] == "realms" && parts[2] == "protocol" && parts[4] == "token":
		f.token(w, r, parts[1])
	case len(parts) >= 2 && parts[0] == "admin" && parts[1] == "realms":
		if r.Header.Get("Authorization") != "Bearer admin-token" {
			reply(w, http.StatusUnauthorized, map[string]string{"error": "HTTP 401 Unauthorized"})
			return
		}
		f.admin(w, r, parts[2:])
	default:
		http.NotFound(w, r)
	}
}

// token is the token endpoint: the administrator's password grant in
// master, a service account's client credentials in a realm.
func (f *Fake) token(w http.ResponseWriter, r *http.Request, name string) {
	_ = r.ParseForm()
	if name == "master" && r.Form.Get("grant_type") == "password" {
		if r.Form.Get("username") != "admin" || r.Form.Get("password") != "admin" {
			reply(w, http.StatusUnauthorized, map[string]string{"error": "invalid_grant"})
			return
		}
		reply(w, http.StatusOK, map[string]any{"access_token": "admin-token", "expires_in": 60})
		return
	}
	rm := f.realms[name]
	id, secret, ok := r.BasicAuth()
	if !ok {
		id, secret = r.Form.Get("client_id"), r.Form.Get("client_secret")
	}
	if rm == nil || r.Form.Get("grant_type") != "client_credentials" {
		reply(w, http.StatusBadRequest, map[string]string{"error": "unsupported_grant_type"})
		return
	}
	c := rm.client(id)
	if c == nil || c.rep["secret"] != secret || c.account == "" {
		reply(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized_client"})
		return
	}
	claims, _ := json.Marshal(map[string]any{"iss": f.URL + "/realms/" + name, "client_id": id, "roles": rm.users[c.account].roles,
		"exp": time.Now().Add(5 * time.Minute).Unix()})
	enc := base64.RawURLEncoding.EncodeToString
	reply(w, http.StatusOK, map[string]any{"access_token": enc([]byte(`{"alg":"none"}`)) + "." + enc(claims) + ".x", "expires_in": 300, "token_type": "Bearer"})
}

func (rm *realm) client(clientID string) *client {
	for _, c := range rm.clients {
		if c.rep["clientId"] == clientID {
			return c
		}
	}
	return nil
}

// admin is the Admin API under /admin/realms.
func (f *Fake) admin(w http.ResponseWriter, r *http.Request, p []string) {
	if len(p) == 0 {
		switch r.Method {
		case http.MethodGet:
			var out []map[string]any
			for _, name := range f.order {
				out = append(out, map[string]any{"realm": name})
			}
			reply(w, http.StatusOK, out)
		case http.MethodPost:
			var rep map[string]any
			if err := json.NewDecoder(r.Body).Decode(&rep); err != nil {
				reply(w, http.StatusBadRequest, nil)
				return
			}
			name, _ := rep["realm"].(string)
			if f.realms[name] != nil {
				reply(w, http.StatusConflict, map[string]string{"errorMessage": "Conflict detected. See logs for details"})
				return
			}
			f.create(name, rep)
			w.WriteHeader(http.StatusCreated)
		}
		return
	}
	rm := f.realms[p[0]]
	if rm == nil {
		reply(w, http.StatusNotFound, map[string]string{"error": "Realm not found."})
		return
	}
	rest := p[1:]
	switch {
	case len(rest) == 0:
		switch r.Method {
		case http.MethodGet:
			reply(w, http.StatusOK, rm.settings)
		case http.MethodPut:
			var rep map[string]any
			_ = json.NewDecoder(r.Body).Decode(&rep)
			for k, v := range rep {
				rm.settings[k] = v
			}
			w.WriteHeader(http.StatusNoContent)
		case http.MethodDelete:
			delete(f.realms, p[0])
			f.order = slices.DeleteFunc(f.order, func(n string) bool { return n == p[0] })
			w.WriteHeader(http.StatusNoContent)
		}
	case rest[0] == "partialImport":
		var in struct {
			IfResourceExists string `json:"ifResourceExists"`
			Roles            *struct{ Realm []map[string]any }
			Clients          []map[string]any `json:"clients"`
			Users            []map[string]any `json:"users"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		added, results := 0, []map[string]any{}
		if in.Roles != nil {
			for _, role := range in.Roles.Realm {
				if name, _ := role["name"].(string); !slices.Contains(rm.roles, name) {
					rm.roles = append(rm.roles, name)
				}
			}
		}
		for _, c := range in.Clients {
			f.putClient(rm, c, in.IfResourceExists == "OVERWRITE", false)
		}
		for _, u := range in.Users {
			id, action, conflict := f.importUser(rm, u)
			if conflict {
				reply(w, http.StatusConflict, map[string]string{"errorMessage": "User exists with same email"})
				return
			}
			if action == "ADDED" {
				added++
			}
			results = append(results, map[string]any{"action": action, "resourceType": "USER", "id": id})
		}
		reply(w, http.StatusOK, map[string]any{"added": added, "results": results})
	case rest[0] == "authentication" && len(rest) == 2 && rest[1] == "flows":
		var out []map[string]any
		for _, a := range rm.flows {
			out = append(out, map[string]any{"alias": a})
		}
		reply(w, http.StatusOK, out)
	case rest[0] == "users" && len(rest) == 2 && rest[1] == "profile":
		if r.Method == http.MethodPut {
			_ = json.NewDecoder(r.Body).Decode(&rm.profile)
			w.WriteHeader(http.StatusOK)
			return
		}
		reply(w, http.StatusOK, rm.profile)
	case rest[0] == "users" && len(rest) >= 2:
		f.users(w, r, rm, rest[1:])
	case rest[0] == "clients" && len(rest) == 1:
		var out []map[string]any
		for _, c := range rm.clients {
			if want := r.URL.Query().Get("clientId"); want == "" || c.rep["clientId"] == want {
				out = append(out, map[string]any{"id": c.id, "clientId": c.rep["clientId"]})
			}
		}
		reply(w, http.StatusOK, out)
	case rest[0] == "clients" && len(rest) == 3 && rest[2] == "service-account-user":
		for _, c := range rm.clients {
			if c.id == rest[1] && c.account != "" {
				reply(w, http.StatusOK, map[string]any{"id": c.account})
				return
			}
		}
		reply(w, http.StatusNotFound, nil)
	case rest[0] == "roles" && len(rest) == 2:
		if !slices.Contains(rm.roles, rest[1]) {
			reply(w, http.StatusNotFound, map[string]string{"error": "Could not find role"})
			return
		}
		reply(w, http.StatusOK, map[string]any{"name": rest[1]})
	case rest[0] == "admin-events":
		var out []map[string]any
		for _, e := range slices.Backward(rm.events) {
			out = append(out, e)
		}
		reply(w, http.StatusOK, out)
	default:
		http.NotFound(w, r)
	}
}

// create makes a realm from its representation, whole.
func (f *Fake) create(name string, rep map[string]any) {
	rm := &realm{settings: map[string]any{}, users: map[string]*user{},
		profile: map[string]any{"attributes": []any{map[string]any{"name": "username", "required": map[string]any{}},
			map[string]any{"name": "email", "required": map[string]any{"roles": []any{"user"}}}}}}
	for k, v := range rep {
		switch k {
		case "clients", "users", "roles", "authenticationFlows", "components", "identityProviders", "identityProviderMappers", "authenticatorConfig":
		default:
			rm.settings[k] = v
		}
	}
	if roles, ok := rep["roles"].(map[string]any); ok {
		for _, x := range asList(roles["realm"]) {
			rm.roles = append(rm.roles, x["name"].(string))
		}
	}
	for _, fl := range asList(rep["authenticationFlows"]) {
		rm.flows = append(rm.flows, fl["alias"].(string))
	}
	for _, c := range asList(rep["clients"]) {
		f.putClient(rm, c, true, true)
	}
	for _, u := range asList(rep["users"]) {
		f.importUser(rm, u)
	}
	// A realm imported whole takes its user profile from its components.
	if comps, ok := rep["components"].(map[string]any); ok {
		for _, c := range asList(comps["org.keycloak.userprofile.UserProfileProvider"]) {
			if cfg, ok := c["config"].(map[string]any); ok {
				if list := asStrings(cfg["kc.user.profile.config"]); len(list) > 0 {
					var up map[string]any
					if json.Unmarshal([]byte(list[0]), &up) == nil {
						rm.profile = up
					}
				}
			}
		}
	}
	f.realms[name] = rm
	f.order = append(f.order, name)
}

// putClient adds or replaces a client; a service-account client gets its
// account — with no role when it comes by a partial import, as
// Keycloak's does.
func (f *Fake) putClient(rm *realm, rep map[string]any, overwrite, whole bool) {
	id, _ := rep["clientId"].(string)
	if c := rm.client(id); c != nil {
		if overwrite {
			c.rep = rep
		}
		return
	}
	c := &client{id: f.newID(), rep: rep}
	if on, _ := rep["serviceAccountsEnabled"].(bool); on {
		c.account = f.newID()
		rm.users[c.account] = &user{rep: map[string]any{"id": c.account, "username": "service-account-" + strings.ToLower(id), "enabled": true}}
	}
	rm.clients = append(rm.clients, c)
}

// importUser adds a user unless one with its id or username is there:
// SKIPPED with that one's id; an email of another user is a conflict. A
// service account of the representation gives its client's account roles.
func (f *Fake) importUser(rm *realm, rep map[string]any) (id, action string, conflict bool) {
	if sa, _ := rep["serviceAccountClientId"].(string); sa != "" {
		if c := rm.client(sa); c != nil && c.account != "" {
			u := rm.users[c.account]
			u.roles = append(u.roles, asStrings(rep["realmRoles"])...)
			return c.account, "SKIPPED", false
		}
	}
	id, _ = rep["id"].(string)
	name, _ := rep["username"].(string)
	email, _ := rep["email"].(string)
	for uid, u := range rm.users {
		if uid == id || u.rep["username"] == name {
			return uid, "SKIPPED", false
		}
		if email != "" && u.rep["email"] == email {
			return "", "", true
		}
	}
	if id == "" {
		id = f.newID()
	}
	rep["id"] = id
	if _, ok := rep["requiredActions"]; !ok {
		rep["requiredActions"] = []any{}
	}
	rm.users[id] = &user{rep: rep, roles: asStrings(rep["realmRoles"])}
	return id, "ADDED", false
}

// users is /users/{id}…: read, change, delete, sign out, the email's
// actions, the realm roles.
func (f *Fake) users(w http.ResponseWriter, r *http.Request, rm *realm, p []string) {
	u := rm.users[p[0]]
	if u == nil {
		reply(w, http.StatusNotFound, map[string]string{"error": "User not found"})
		return
	}
	switch {
	case len(p) == 1 && r.Method == http.MethodGet:
		reply(w, http.StatusOK, u.rep)
	case len(p) == 1 && r.Method == http.MethodPut:
		var rep map[string]any
		_ = json.NewDecoder(r.Body).Decode(&rep)
		for k, v := range rep {
			u.rep[k] = v
		}
		w.WriteHeader(http.StatusNoContent)
	case len(p) == 1 && r.Method == http.MethodDelete:
		delete(rm.users, p[0])
		rm.events = append(rm.events, map[string]any{"id": strconv.Itoa(len(rm.events) + 1), "time": time.Now().UnixMilli(),
			"operationType": "DELETE", "resourceType": "USER", "resourcePath": "users/" + p[0]})
		w.WriteHeader(http.StatusNoContent)
	case len(p) == 2 && p[1] == "logout":
		w.WriteHeader(http.StatusNoContent)
	case len(p) == 2 && p[1] == "execute-actions-email":
		var actions []any
		_ = json.NewDecoder(r.Body).Decode(&actions)
		u.rep["requiredActions"] = actions
		w.WriteHeader(http.StatusNoContent)
	case len(p) == 3 && p[1] == "role-mappings" && p[2] == "realm":
		var roles []map[string]any
		_ = json.NewDecoder(r.Body).Decode(&roles)
		for _, role := range roles {
			if name, _ := role["name"].(string); !slices.Contains(u.roles, name) {
				u.roles = append(u.roles, name)
			}
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		http.NotFound(w, r)
	}
}

func asList(v any) []map[string]any {
	list, _ := v.([]any)
	var out []map[string]any
	for _, x := range list {
		if m, ok := x.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func asStrings(v any) []string {
	list, _ := v.([]any)
	var out []string
	for _, x := range list {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
