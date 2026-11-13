package auth_test

import (
	"bytes"
	"context"
	"log/slog"
	"testing"
	"time"

	auth "github.com/Aniket-Rathour/auth-module"
	"github.com/Aniket-Rathour/auth-module/authtest"
	"github.com/Aniket-Rathour/auth-module/token"
)

const (
	goodPW   = "correct horse battery staple"
	testMail = "alice@example.com"
)

var (
	start = time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	ci    = auth.ClientInfo{IP: "203.0.113.9", UserAgent: "test/1.0", Device: "Test device"}
	ctx   = context.Background()
)

// env is a Service wired to fakes, with handles to look inside them.
type env struct {
	svc      *auth.Service
	users    *authtest.Users
	sessions *authtest.Sessions
	refresh  *authtest.Refresh
	tokens   *authtest.Tokens
	mailer   *authtest.Mailer
	limiter  *authtest.Limiter
	hasher   *authtest.Hasher
	clock    *authtest.Clock
	issuer   *token.Issuer
	logs     *bytes.Buffer
}

func newIssuer(t testing.TB) *token.Issuer {
	t.Helper()
	key, err := token.GenerateKey("k1")
	if err != nil {
		t.Fatal(err)
	}
	iss, err := token.NewIssuer(token.Config{Issuer: "https://auth.example", Audience: "example-api", Lifetime: 10 * time.Minute, Leeway: 30 * time.Second, Signing: key})
	if err != nil {
		t.Fatal(err)
	}
	return iss
}

func newEnv(t testing.TB, mutate ...func(*auth.Config)) *env {
	t.Helper()
	e := &env{
		users: authtest.NewUsers(), sessions: authtest.NewSessions(), refresh: authtest.NewRefresh(), tokens: authtest.NewTokens(),
		mailer: authtest.NewMailer(), hasher: authtest.NewHasher(), clock: authtest.NewClock(start), issuer: newIssuer(t), logs: &bytes.Buffer{},
	}
	e.limiter = authtest.NewLimiter(e.clock, 5, 15*time.Minute)
	cfg := auth.DefaultConfig()
	for _, m := range mutate {
		m(&cfg)
	}
	svc, err := auth.New(auth.Deps{
		Users: e.users, Sessions: e.sessions, Refresh: e.refresh, Tokens: e.tokens,
		Mailer: e.mailer, Limiter: e.limiter, Hasher: e.hasher, Access: e.issuer,
	}, cfg, auth.WithClock(e.clock), auth.WithPurger(e.users), auth.WithLogger(slog.New(slog.NewJSONHandler(e.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))))
	if err != nil {
		t.Fatal(err)
	}
	e.svc = svc
	return e
}

// signUp registers and verifies an account, returning its id.
func (e *env) signUp(t testing.TB, email, pw string) string {
	t.Helper()
	if err := e.svc.Register(ctx, email, pw, ci); err != nil {
		t.Fatal(err)
	}
	sent := e.mailer.Of(authtest.KindVerify)
	if err := e.svc.VerifyEmail(ctx, sent[len(sent)-1].Token, ci); err != nil {
		t.Fatal(err)
	}
	norm, _ := auth.NormalizeEmail(email)
	u, err := e.users.ByEmail(ctx, norm)
	if err != nil {
		t.Fatal(err)
	}
	return u.ID
}

func (e *env) login(t testing.TB) auth.Tokens {
	t.Helper()
	tk, err := e.svc.Login(ctx, testMail, goodPW, ci)
	if err != nil {
		t.Fatal(err)
	}
	return tk
}
