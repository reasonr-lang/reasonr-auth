// Command reasonr-auth is the authentication module's tool (plan 0035):
//
//	reasonr-auth realm [--engine URL] [--internal URL] [--tenant T] [--check file] [dir]
//	    print the tenant's Keycloak realm made from the model in dir (src by
//	    default); --check compares it with a file and fails on a difference
//	reasonr-auth apply --keycloak URL [--admin user] [--engine URL] [--internal URL] [--tenant T] [dir]
//	    create the realm in Keycloak, or bring it to the model
//	reasonr-auth seed --keycloak URL [--admin user] --engine URL [--tenant T] [--password P] [dir]
//	    add the people of the engine's sign-in portal (test mode or a demo
//	    tenant) as the realm's users with the same ids and one password
//	reasonr-auth serve --keycloak URL [--admin user] --engine URL [--api URL] [--listen :8091] [--test-auth | --secret-env V]
//	    the integration service of Auth.Identity: invitations, disabling,
//	    signing out and deleting accounts in the tenant's realm; deletions
//	    in Keycloak's console reach the model. It answers the engine with a
//	    token signed by the secret in REASONR_INTEGRATIONS_SECRET (the
//	    engine's jwt authentication shares it), or the test scheme
//
// realm and apply take --smtp host:port and --from: the mail Keycloak sends
// (invitations); --phone the customer apps that sign in by phone on their
// own screens (the engine's phone provider, brokered).
// The administrator's password is in KEYCLOAK_ADMIN_PASSWORD.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"

	"github.com/reasonr-lang/reasonr-auth/identity"
	"github.com/reasonr-lang/reasonr-auth/keycloak"
	reasonr "github.com/reasonr-lang/reasonr-compiler"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

// run is the command with args: its exit code.
func run(argv []string, stdout, stderr io.Writer) int {
	if len(argv) < 1 {
		return usage(stderr)
	}
	cmd, args := argv[0], argv[1:]
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	engine := fs.String("engine", "http://localhost:8080", "the engine's address as browsers see it")
	internal := fs.String("internal", "", "the engine's address as Keycloak reaches it; --engine by default")
	tenant := fs.String("tenant", "default", "the tenant: the realm's name")
	title := fs.String("title", "", "the realm's display name")
	check := fs.String("check", "", "realm: compare with this file")
	kc := fs.String("keycloak", "", "Keycloak's address")
	admin := fs.String("admin", "admin", "Keycloak's administrator (master realm); the password in KEYCLOAK_ADMIN_PASSWORD")
	password := fs.String("password", "demo", "seed: the users' password")
	smtp := fs.String("smtp", "", "realm, apply: Keycloak's mail server host:port")
	phoneApps := fs.String("phone", "", "realm, apply: the apps that sign in by phone on their own screens, by comma (Rider,Driver)")
	from := fs.String("from", "", "realm, apply: the sender of Keycloak's mail")
	listen := fs.String("listen", ":8091", "serve: the address")
	api := fs.String("api", "", "serve: the engine's API as the service reaches it; --engine by default")
	testAuth := fs.Bool("test-auth", false, "serve: answer the engine with the test scheme (reasonrd dev)")
	secretEnv := fs.String("secret-env", "REASONR_INTEGRATIONS_SECRET", "serve: the variable with the secret the engine's jwt authentication shares")
	systemsEnv := fs.String("systems-env", "REASONR_SYSTEMS_SECRET", "realm, apply, serve: the variable with the master secret of the external systems' service accounts")
	agents := fs.Bool("agents", false, "realm, apply: the public client mcp for AI agents")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	dir := "src"
	if fs.NArg() > 0 {
		dir = fs.Arg(0)
	}
	ctx := context.Background()
	opts := keycloak.Options{Tenant: *tenant, Engine: *engine, Internal: *internal, Title: *title, SMTP: *smtp, From: *from}
	if *phoneApps != "" {
		opts.Phone = strings.Split(*phoneApps, ",")
	}
	opts.Agents = *agents
	if v := os.Getenv(*systemsEnv); v != "" {
		opts.SystemSecret = []byte(v)
	}
	k := &keycloak.Admin{URL: *kc, User: *admin, Password: os.Getenv("KEYCLOAK_ADMIN_PASSWORD")}
	fail := func(err error) int {
		fmt.Fprintln(stderr, "reasonr-auth:", err)
		return 1
	}
	need := func(v, flag string) bool {
		if v == "" {
			fmt.Fprintf(stderr, "reasonr-auth: %s is needed\n", flag)
		}
		return v != ""
	}
	switch cmd {
	case "realm":
		m, code := build(dir, stderr)
		if m == nil {
			return code
		}
		data, err := json.MarshalIndent(keycloak.Generate(m, opts), "", "  ")
		if err != nil {
			return fail(err)
		}
		data = append(data, '\n')
		if *check != "" {
			old, err := os.ReadFile(*check)
			if err != nil {
				return fail(err)
			}
			if !bytes.Equal(bytes.TrimSpace(old), bytes.TrimSpace(data)) {
				fmt.Fprintf(stderr, "reasonr-auth: the model changed the realm: regenerate %s (reasonr-auth realm > %s) and apply it\n", *check, *check)
				return 1
			}
			return 0
		}
		_, _ = stdout.Write(data)
	case "apply":
		if !need(*kc, "--keycloak") {
			return 2
		}
		m, code := build(dir, stderr)
		if m == nil {
			return code
		}
		created, err := k.Apply(ctx, keycloak.Generate(m, opts))
		if err != nil {
			return fail(err)
		}
		fmt.Fprintf(stdout, "realm %s %s\n", *tenant, map[bool]string{true: "created", false: "updated"}[created])
	case "seed":
		if !need(*kc, "--keycloak") {
			return 2
		}
		m, code := build(dir, stderr)
		if m == nil {
			return code
		}
		people, err := keycloak.People(ctx, *engine, *tenant, nil)
		if err != nil {
			return fail(err)
		}
		added, err := k.AddUsers(ctx, *tenant, keycloak.Seed(people, keycloak.PeopleRoles(m.Schema()), *password))
		if err != nil {
			return fail(err)
		}
		fmt.Fprintf(stdout, "realm %s: %d users added of %d people, password %q\n", *tenant, added, len(people), *password)
	case "serve":
		if !need(*kc, "--keycloak") {
			return 2
		}
		srv := &identity.Server{Service: &identity.Service{Admin: k, Engine: *engine}, Engine: cmpOr(*api, *engine), Token: identity.TestToken}
		switch {
		case *testAuth:
		case len(opts.SystemSecret) > 0: // the service account of role identity in the tenant's realm
			srv.Token = (&keycloak.ClientCredentials{Keycloak: *kc, Role: "identity", Master: opts.SystemSecret}).Token
		case os.Getenv(*secretEnv) != "":
			srv.Token = identity.SecretToken([]byte(os.Getenv(*secretEnv)))
		default:
			fmt.Fprintf(stderr, "reasonr-auth: serve answers the engine as the service account of role identity (%s), with the secret its jwt authentication shares (%s), or --test-auth\n", *systemsEnv, *secretEnv)
			return 2
		}
		// Deletions in Keycloak's console reach the model.
		go (&identity.Poller{Admin: k, Answer: srv.Answer, Log: slog.Default()}).Run(ctx)
		fmt.Fprintf(stdout, "reasonr-auth: Identity at %s\n", *listen)
		return fail(http.ListenAndServe(*listen, srv))
	default:
		return usage(stderr)
	}
	return 0
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// build is the model in dir; nil — its errors are printed, with the code.
func build(dir string, stderr io.Writer) (*reasonr.Model, int) {
	m, err := reasonr.Build(dir, reasonr.Options{})
	if errs, ok := err.(*reasonr.Errors); ok {
		_, _ = stderr.Write(errs.Text)
		return nil, 1
	}
	if err != nil {
		fmt.Fprintln(stderr, "reasonr-auth:", err)
		return nil, 1
	}
	return m, 0
}

func usage(stderr io.Writer) int {
	fmt.Fprintln(stderr, "usage: reasonr-auth realm|apply|seed|serve [flags] [dir]")
	return 2
}
