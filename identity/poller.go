package identity

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"github.com/reasonr-lang/reasonr-auth/keycloak"
)

// Poller brings Keycloak's changes to the model (plan 0035, §4.6): an
// account an administrator deleted in a realm's console is Deleted for
// the tenant, and the model forgets the person. Keycloak has no webhooks;
// polling its admin events needs no extension. A deletion the model asked
// for comes back too: forgetting twice is harmless.
type Poller struct {
	Admin *keycloak.Admin
	// Answer sends a command to the model (Server.Answer).
	Answer func(ctx context.Context, tenant string, a *Answer) error
	Every  time.Duration // 0 — 30 s
	Log    *slog.Logger

	since map[string]time.Time
	seen  map[string]bool
}

// Run polls until ctx ends, from the moment it starts.
func (p *Poller) Run(ctx context.Context) {
	every := p.Every
	if every == 0 {
		every = 30 * time.Second
	}
	start := time.Now()
	for {
		if err := p.Poll(ctx, start); err != nil && p.Log != nil {
			p.Log.Warn("Keycloak's events are not read", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
	}
}

// Poll reads every realm's deletions once: since the last one it saw, or
// since start for a realm it has not read yet.
func (p *Poller) Poll(ctx context.Context, start time.Time) error {
	if p.since == nil {
		p.since, p.seen = map[string]time.Time{}, map[string]bool{}
	}
	realms, err := p.Admin.Realms(ctx)
	if err != nil {
		return err
	}
	for _, realm := range realms {
		since, ok := p.since[realm]
		if !ok {
			since = start
		}
		es, err := p.Admin.UserDeletions(ctx, realm, since)
		if err != nil {
			return err
		}
		for _, e := range es {
			key := realm + "/" + e.ID + "/" + e.ResourcePath
			if p.seen[key] {
				continue
			}
			id := strings.TrimPrefix(e.ResourcePath, "users/")
			if err := p.Answer(ctx, realm, &Answer{Path: "/api/Auth.User/" + id + "/Deleted", Args: struct{}{}}); err != nil {
				return err // the next poll tries again
			}
			p.seen[key] = true
			if t := time.UnixMilli(e.Time); t.After(since) {
				since = t
			}
		}
		p.since[realm] = since
	}
	return nil
}
