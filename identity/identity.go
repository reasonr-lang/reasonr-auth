// Package identity is the module's integration with Keycloak (plan 0035,
// §4.5): the requests of the external system Auth.Identity run over the
// Admin API in the realm of the request's tenant (a realm per tenant). An
// integration service mounts Service.Handle; Server is a whole one by the
// engine's contract, for a project that has no service of its own.
package identity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/reasonr-lang/reasonr-auth/keycloak"
)

// Service runs Identity's requests.
type Service struct {
	Admin *keycloak.Admin
	// Engine is the engine's address as browsers see it: an invitation's
	// link leads to /ui/<app>/ there.
	Engine string
}

// Answer is a command the model gets back, from role identity.
type Answer struct {
	Path string // /api/Auth.User/{id}/InviteFailed
	Args any
}

// args are a request's arguments (canonical JSON).
type args struct {
	UserID  string  `json:"userId"`
	Email   string  `json:"email"`
	Name    *string `json:"name"`
	AppName string  `json:"appName"`
}

// Handle runs request of tenant: invite, disable, enable, signOut,
// remove. An answer, if any, goes to the model.
func (s *Service) Handle(ctx context.Context, tenant, request string, body []byte) (*Answer, error) {
	var a args
	if err := json.Unmarshal(body, &a); err != nil || a.UserID == "" {
		return nil, fmt.Errorf("identity.%s: arguments: %s", request, body)
	}
	switch request {
	case "invite":
		name := ""
		if a.Name != nil {
			name = *a.Name
		}
		redirect := strings.TrimSuffix(s.Engine, "/") + "/ui/" + a.AppName + "/"
		err := s.Admin.Invite(ctx, tenant, a.UserID, a.Email, name, a.AppName, redirect)
		if errors.Is(err, keycloak.ErrEmailTaken) {
			return &Answer{Path: "/api/Auth.User/" + a.UserID + "/InviteFailed", Args: map[string]string{"reason": err.Error()}}, nil
		}
		return nil, err
	case "disable":
		return nil, s.Admin.SetEnabled(ctx, tenant, a.UserID, false)
	case "enable":
		return nil, s.Admin.SetEnabled(ctx, tenant, a.UserID, true)
	case "signOut":
		return nil, s.Admin.SignOut(ctx, tenant, a.UserID)
	case "remove":
		return nil, s.Admin.DeleteUser(ctx, tenant, a.UserID)
	}
	return nil, fmt.Errorf("identity: no request %q", request)
}
