// Command demo is a complete auth server built from the pieces of auth-module: Postgres for
// accounts and sessions, Redis for rate limits (or memory if there is no Redis), SMTP or a
// console mailer, redacted JSON logs, Prometheus metrics on a separate port, background
// cleanup, and a graceful shutdown.
//
//	DATABASE_URL=postgres://... AUTH_MIGRATE=true AUTH_INSECURE_DEV=true AUTH_DEV_EPHEMERAL_KEY=true \
//	AUTH_ISSUER=demo AUTH_AUDIENCE=demo-api go run .
//
// All settings are environment variables; see .env.example and docs/deploy.md.
//
//	demo grant <email> <role>    give an account a role (needs DATABASE_URL), then exit
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"

	auth "github.com/Aniket-Rathour/auth-module"
	"github.com/Aniket-Rathour/auth-module/httpapi"
	"github.com/Aniket-Rathour/auth-module/httpauth"
	"github.com/Aniket-Rathour/auth-module/mailer"
	"github.com/Aniket-Rathour/auth-module/metrics"
	"github.com/Aniket-Rathour/auth-module/password"
	"github.com/Aniket-Rathour/auth-module/postgres"
	"github.com/Aniket-Rathour/auth-module/ratelimit"
	"github.com/Aniket-Rathour/auth-module/ratelimit/redislimit"
	"github.com/Aniket-Rathour/auth-module/redact"
	"github.com/Aniket-Rathour/auth-module/token"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	var err error
	if len(os.Args) > 1 && os.Args[1] == "grant" {
		err = grant(ctx, os.Args[2:])
	} else {
		err = run(ctx)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "demo:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	cfg, err := load()
	if err != nil {
		return fmt.Errorf("bad configuration:\n%w", err)
	}
	// Every log record passes through the redactor.
	log := slog.New(redact.NewHandler(slog.NewJSONHandler(os.Stdout, nil)))
	slog.SetDefault(log)

	if cfg.Migrate {
		if err := postgres.Migrate(cfg.DatabaseURL); err != nil {
			return err
		}
		log.Info("database schema is up to date")
	}
	pool, err := pgxpool.New(ctx, cfg.DatabaseURL)
	if err != nil {
		return fmt.Errorf("database: %w", err)
	}
	defer pool.Close()
	if err := pool.Ping(ctx); err != nil {
		return fmt.Errorf("database: %w", err)
	}
	st := postgres.New(pool)

	issuer, err := newIssuer(cfg, log)
	if err != nil {
		return err
	}
	hasher, err := password.New(password.Recommended)
	if err != nil {
		return err
	}
	limiter, closeLimiter, err := newLimiter(ctx, cfg, log)
	if err != nil {
		return err
	}
	defer closeLimiter()
	mail, closeMail, err := newMailer(cfg, log)
	if err != nil {
		return err
	}

	reg := metrics.NewRegistry()
	acfg := auth.DefaultConfig()
	acfg.RefreshLifetime, acfg.SessionLifetime, acfg.VerifyLifetime, acfg.ResetLifetime, acfg.DeletedRetention =
		cfg.RefreshTTL, cfg.SessionTTL, cfg.VerifyTTL, cfg.ResetTTL, cfg.DeletedRetention
	svc, err := auth.New(auth.Deps{
		Users: st.Users, Sessions: st.Sessions, Refresh: st.Refresh, Tokens: st.Tokens,
		Mailer: mail, Limiter: limiter, Hasher: hasher, Access: issuer,
	}, acfg, auth.WithLogger(log), auth.WithTransactor(st.Tx), auth.WithPurger(st.Users),
		auth.WithAuditor(auth.MultiAuditor(st.Audit, metrics.NewAuditor(reg))))
	if err != nil {
		return err
	}

	handler, err := newHandler(cfg, svc, st, log)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Addr: cfg.Listen, Handler: httpauth.AccessLog(log)(handler),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second,
		MaxHeaderBytes: 16 << 10,
	}
	// Metrics are for operators: separate port, bound to loopback by default.
	msrv := &http.Server{Addr: cfg.MetricsListen, Handler: reg.Handler(), ReadHeaderTimeout: 5 * time.Second}

	jobsCtx, cancelJobs := context.WithCancel(ctx)
	defer cancelJobs()
	go runJobs(jobsCtx, svc, st, cfg, log)

	errc := make(chan error, 2)
	for _, s := range []*http.Server{srv, msrv} {
		go func() {
			log.Info("listening", "addr", s.Addr)
			if err := s.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
				errc <- err
			}
		}()
	}

	select {
	case err := <-errc:
		return fmt.Errorf("server: %w", err)
	case <-ctx.Done():
	}

	// Graceful shutdown: stop taking requests, let running ones finish, deliver queued email, close the database.
	log.Info("shutting down")
	sctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cancelJobs()
	var errs []error
	errs = append(errs, srv.Shutdown(sctx), msrv.Shutdown(sctx), closeMail(sctx))
	if err := errors.Join(errs...); err != nil {
		log.Error("shutdown was not clean", "error", err)
		return err
	}
	log.Info("stopped")
	return nil
}

func newHandler(cfg config, svc *auth.Service, st *postgres.Stores, log *slog.Logger) (http.Handler, error) {
	hc := httpapi.Config{
		Service: svc, ClientIP: httpauth.ClientIP(cfg.TrustedProxies), DisableHSTS: cfg.InsecureDev, Logger: log,
		Ready: st.Ping,
	}
	if cfg.Cookies {
		cookies := httpauth.DefaultCookies()
		cookies.AllowInsecure = cfg.InsecureDev
		csrf, err := httpauth.NewCSRF(httpauth.CSRFConfig{Secret: cfg.CSRFSecret, Secure: !cfg.InsecureDev, AllowedOrigins: cfg.AllowedOrigins})
		if err != nil {
			return nil, err
		}
		hc.Cookies, hc.CSRF = &cookies, csrf
	}
	if len(cfg.AllowedOrigins) > 0 {
		cors, err := httpauth.NewCORS(httpauth.CORSConfig{AllowedOrigins: cfg.AllowedOrigins, AllowCredentials: cfg.Cookies, MaxAge: 10 * time.Minute})
		if err != nil {
			return nil, err
		}
		hc.CORS = cors
	}
	api, err := httpapi.New(hc)
	if err != nil {
		return nil, err
	}

	// One protected route of our own, to show roles: GET /admin/ping needs the "admin" role.
	rbac := httpauth.NewRBAC(map[string][]httpauth.Permission{"admin": {"admin:ping"}})
	opts := httpauth.Options{Logger: log}
	if cfg.Cookies {
		opts.AccessCookie = hc.Cookies.AccessCookieName()
	}
	ping := httpauth.Headers(httpauth.HeaderOptions{HSTS: !cfg.InsecureDev})(
		httpauth.Authenticate(svc, opts)(rbac.Require("admin:ping")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id, _ := httpauth.UserID(r.Context())
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"pong":true,"user_id":%q}`+"\n", id)
		}))))
	mux := http.NewServeMux()
	mux.Handle("GET /admin/ping", ping)
	mux.Handle("/", api)
	return mux, nil
}

func newIssuer(cfg config, log *slog.Logger) (*token.Issuer, error) {
	tc := token.Config{Issuer: cfg.Issuer, Audience: cfg.Audience, Lifetime: cfg.AccessTTL, Leeway: 30 * time.Second}
	if cfg.EphemeralKey {
		k, err := token.GenerateKey("ephemeral")
		if err != nil {
			return nil, err
		}
		tc.Signing = k
		log.Warn("using an ephemeral signing key: every token dies when this process stops")
	} else {
		priv, err := token.LoadPrivateKeyFile(cfg.KeyPath)
		if err != nil {
			return nil, fmt.Errorf("signing key: %w", err)
		}
		tc.Signing = token.Key{ID: cfg.KeyID, Private: priv}
	}
	for _, r := range cfg.RetiredKeys {
		id, path, ok := strings.Cut(r, "=")
		if !ok {
			return nil, fmt.Errorf("AUTH_RETIRED_PUBLIC_KEYS: %q is not id=path", r)
		}
		pem, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		pub, err := token.ParsePublicKeyPEM(pem)
		if err != nil {
			return nil, fmt.Errorf("retired key %s: %w", id, err)
		}
		tc.Retired = append(tc.Retired, token.PublicKey{ID: id, Key: pub})
	}
	return token.NewIssuer(tc)
}

// goRedis is the glue between go-redis and redislimit.
type goRedis struct{ c *redis.Client }

func (g goRedis) Eval(ctx context.Context, script string, keys []string, args ...any) (any, error) {
	return g.c.Eval(ctx, script, keys, args...).Result()
}

type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now().UTC() }

func newLimiter(ctx context.Context, cfg config, log *slog.Logger) (auth.RateLimiter, func(), error) {
	rc := ratelimit.DefaultConfig()
	if cfg.RedisURL == "" {
		log.Warn("REDIS_URL is not set: rate limits are kept in memory, per process")
		l, err := ratelimit.New(rc, systemClock{})
		return l, func() {}, err
	}
	opts, err := redis.ParseURL(cfg.RedisURL)
	if err != nil {
		return nil, nil, fmt.Errorf("REDIS_URL: %w", err)
	}
	client := redis.NewClient(opts)
	if err := client.Ping(ctx).Err(); err != nil {
		_ = client.Close()
		return nil, nil, fmt.Errorf("redis: %w", err)
	}
	l, err := redislimit.New(goRedis{client}, rc, systemClock{}, "auth:rl:")
	return l, func() { _ = client.Close() }, err
}

type closer func(ctx context.Context) error

func newMailer(cfg config, log *slog.Logger) (auth.Mailer, closer, error) {
	links := mailer.Links{
		Verify: cfg.PublicURL + "/verify?token={token}", Reset: cfg.PublicURL + "/reset-password?token={token}", EmailChange: cfg.PublicURL + "/confirm-email?token={token}",
	}
	if cfg.Mailer == "console" {
		c, err := mailer.NewConsole(os.Stdout, cfg.AppName, links)
		return c, func(context.Context) error { return nil }, err
	}
	mode := map[string]mailer.TLSMode{"starttls": mailer.TLSStartTLS, "implicit": mailer.TLSImplicit, "none": mailer.TLSNone}[cfg.SMTPTLS]
	m, err := mailer.NewSMTP(mailer.SMTPConfig{
		Host: cfg.SMTPHost, Port: cfg.SMTPPort, Username: cfg.SMTPUser, Password: cfg.SMTPPassword, From: cfg.MailFrom,
		AppName: cfg.AppName, Links: links, TLS: mode, Logger: log, AllowInsecureLinks: cfg.InsecureDev,
	})
	if err != nil {
		return nil, nil, err
	}
	return m, m.Close, nil
}

// runJobs does the periodic cleanup: deleted accounts past their retention, ended sessions, expired
// tokens and old audit rows. They are safe to run from several instances at once.
func runJobs(ctx context.Context, svc *auth.Service, st *postgres.Stores, cfg config, log *slog.Logger) {
	run := func() {
		now := time.Now().UTC()
		if n, err := svc.PurgeDeleted(ctx); err != nil {
			log.Error("purge failed", "error", err)
		} else if n > 0 {
			log.Info("purged deleted accounts", "count", n)
		}
		if c, err := st.Cleanup(ctx, now.Add(-7*24*time.Hour)); err != nil {
			log.Error("cleanup failed", "error", err)
		} else if c.Sessions+c.OneTimeTokens > 0 {
			log.Info("cleaned old rows", "sessions", c.Sessions, "tokens", c.OneTimeTokens)
		}
		if n, err := st.Audit.DeleteBefore(ctx, now.Add(-cfg.AuditRetention)); err != nil {
			log.Error("audit retention failed", "error", err)
		} else if n > 0 {
			log.Info("deleted old audit events", "count", n)
		}
	}
	select {
	case <-time.After(30 * time.Second): // not during startup
	case <-ctx.Done():
		return
	}
	run()
	t := time.NewTicker(6 * time.Hour)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			run()
		case <-ctx.Done():
			return
		}
	}
}

func grant(ctx context.Context, args []string) error {
	if len(args) != 2 {
		return errors.New("usage: demo grant <email> <role>")
	}
	url := env("DATABASE_URL", "")
	if url == "" {
		return errors.New("DATABASE_URL is required")
	}
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		return err
	}
	defer pool.Close()
	st := postgres.New(pool)
	email, err := auth.NormalizeEmail(args[0])
	if err != nil {
		return err
	}
	u, err := st.Users.ByEmail(ctx, email)
	if err != nil {
		return fmt.Errorf("no account for that address: %w", err)
	}
	if err := st.Users.GrantRole(ctx, u.ID, args[1]); err != nil {
		return err
	}
	fmt.Printf("granted %q to %s\n", args[1], u.ID)
	return nil
}
