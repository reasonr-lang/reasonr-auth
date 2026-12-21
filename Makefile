# The module is checked with the released framework tools: reasonr (the
# compiler) and reasonrd (the standard engine) from PATH; make tools installs
# them into $(go env GOPATH)/bin.
# reasonr from reasonr-compiler at COMPILER, reasonrd from reasonr-dist at REASONR.
COMPILER ?= v0.7.11
REASONR ?= v0.7.11

.PHONY: check tools web go publish api-diff

check: web go
	reasonr fmt --check src
	reasonr check
	reasonrd test src

# The Keycloak realm from the model, the Admin API and reasonr-auth: the
# tests against a real Keycloak run when REASONR_KEYCLOAK names one
# (docker compose -f env/compose.yaml up -d; REASONR_KEYCLOAK=http://localhost:8180).
go:
	gofmt -l . | (! grep .)
	go vet ./...
	go test ./...

# The sign-in portal (web/, npm @reasonr/auth-web): types and tests.
web:
	cd web && npm ci --no-audit --no-fund && npm run typecheck && npm test

# The portal to npmjs.com (an account that owns the @reasonr scope); the
# runtime builds (reasonr-web) take it from there.
publish:
	cd web && npm publish

tools:
	go install github.com/reasonr-lang/reasonr-compiler/cmd/reasonr@$(COMPILER)
	go install github.com/reasonr-lang/reasonr-dist/cmd/reasonrd@$(REASONR)

# The Go API changes since the last release (compiler plan 0056, F3): an
# incompatible one fails unless a commit says why (Breaks-API: <why>).
api-diff:
	ci/api-diff.sh .
