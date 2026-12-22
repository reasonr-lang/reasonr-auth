package keycloak

import (
	"context"
	"net/url"
	"os"
	"testing"

	"github.com/reasonr-lang/reasonr-auth/keycloak/keycloaktest"
	reasonr "github.com/reasonr-lang/reasonr-compiler"
)

// TestProfile: a realm made whole from its representation, as
// keycloak-config-cli or Keycloak's import makes it, has the user profile
// of a person with only a phone: nothing but the username required, the
// phone_number attribute kept.
func TestProfile(t *testing.T) {
	kc := os.Getenv("REASONR_KEYCLOAK")
	if kc == "" {
		kc = keycloaktest.New(t).URL
	}
	k := &Admin{URL: kc, User: "admin", Password: cmpOr(os.Getenv("KEYCLOAK_ADMIN_PASSWORD"), "admin")}
	ctx := context.Background()
	m, err := reasonr.Build("../src", reasonr.Options{})
	if err != nil {
		t.Fatal(err)
	}
	r := Generate(m, Options{Tenant: "profile-test", Engine: "http://localhost:8080"})
	_ = k.Delete(ctx, r.Realm)
	t.Cleanup(func() { _ = k.Delete(ctx, r.Realm) })
	if created, err := k.Apply(ctx, r); err != nil || !created {
		t.Fatalf("create: %v %v", created, err)
	}
	var up struct {
		Attributes []struct {
			Name     string
			Required any
		}
		UnmanagedAttributePolicy string
	}
	if _, err := k.do(ctx, "GET", "/"+url.PathEscape(r.Realm)+"/users/profile", nil, &up); err != nil {
		t.Fatal(err)
	}
	for _, a := range up.Attributes {
		if a.Name != "username" && a.Required != nil {
			t.Errorf("%s is required", a.Name)
		}
	}
	if up.UnmanagedAttributePolicy != "ADMIN_EDIT" {
		t.Errorf("unmanaged attributes: %q", up.UnmanagedAttributePolicy)
	}
}
