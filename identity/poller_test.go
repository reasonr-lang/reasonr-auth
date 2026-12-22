package identity_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"sync"
	"testing"
	"time"

	"github.com/reasonr-lang/reasonr-auth/identity"
	"github.com/reasonr-lang/reasonr-auth/keycloak"
	reasonr "github.com/reasonr-lang/reasonr-compiler"
)

// TestPoller: a user deleted in a realm's console reaches the model as
// Deleted for that tenant, once.
func TestPoller(t *testing.T) {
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
		if _, err := k.Apply(ctx, keycloak.Generate(m, keycloak.Options{Tenant: realm, Engine: "http://localhost:8080"})); err != nil {
			t.Fatal(err)
		}
		start := time.Now().Add(-time.Second)
		gone := id()
		if _, err := k.AddUsers(ctx, realm, []keycloak.User{{ID: gone, Username: "gone." + hex.EncodeToString(b), Enabled: true}}); err != nil {
			t.Fatal(err)
		}
		if err := k.DeleteUser(ctx, realm, gone); err != nil {
			t.Fatal(err)
		}
		var mu sync.Mutex
		var got []string
		p := &identity.Poller{Admin: k, Answer: func(_ context.Context, tenant string, a *identity.Answer) error {
			mu.Lock()
			defer mu.Unlock()
			if tenant == realm {
				got = append(got, a.Path)
			}
			return nil
		}}
		for range 2 {
			if err := p.Poll(ctx, start); err != nil {
				t.Fatal(err)
			}
		}
		if len(got) != 1 || got[0] != "/api/Auth.User/"+gone+"/Deleted" {
			t.Fatalf("the answers: %v", got)
		}
	})
}
