# The module is checked with the released framework tools: reasonr (the
# compiler) and reasonrd (the standard engine) from PATH; make tools installs
# them into $(go env GOPATH)/bin.
# reasonr from reasonr-compiler at COMPILER, reasonrd from reasonr-dist at REASONR.
COMPILER ?= v0.8.1
REASONR ?= v0.8.1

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

# The stages of continuous delivery (reasonr-release): commit — the fast
# checks, no service, run before every commit by .githooks/pre-commit
# (git config core.hooksPath .githooks) and first in a release, every
# repository at once; acceptance — the slower checks, against the
# services (REASONR_TEST_*), after it.
.PHONY: commit acceptance npm-check
commit: npm-check
	gofmt -l . | (! grep .)
	go vet ./...
	go test ./...
	cd web && npm ci --no-audit --no-fund && npm run typecheck && npm test
	reasonr fmt --check src
	reasonr check
	reasonrd test --driver memory src
# Against a real Keycloak (REASONR_KEYCLOAK) and through the API.
acceptance:
	@test -n "$(REASONR_KEYCLOAK)" || { echo "REASONR_KEYCLOAK: a Keycloak (docker compose -f env/compose.yaml up -d)"; exit 1; }
	go test -count=1 ./identity ./keycloak
	reasonrd test --driver api src

# The release's npm.yml publishing, run dry on the packages npm pack makes
# of these directories, from a relative directory as the workflow does:
# the command a release runs on its tarballs is the one checked here
# (0.8.1's took a tarball's path for a GitHub repository).
NPM_PACKAGES = web
npm-check:
	@d=npm-check.tarballs; rm -rf $$d; mkdir $$d; trap 'rm -rf npm-check.tarballs' EXIT; \
	for p in $(NPM_PACKAGES); do (cd $$p && npm pack --silent --pack-destination "$(CURDIR)/$$d" > /dev/null) || exit 1; done; \
	.github/npm-publish.sh --dry-run $$d

