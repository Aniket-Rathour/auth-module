package auth_test

import (
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	auth "github.com/Aniket-Rathour/auth-module"
	"github.com/Aniket-Rathour/auth-module/authtest"
	"github.com/Aniket-Rathour/auth-module/password"
)

// realEnv uses the real Argon2id hasher and the real token issuer, so the timing and
// logging checks are about the code that will actually run.
func realEnv(t testing.TB, maxFails int) *env {
	t.Helper()
	e := newEnv(t)
	h, err := password.New(password.Floor)
	if err != nil {
		t.Fatal(err)
	}
	e.limiter = authtest.NewLimiter(e.clock, maxFails, 15*time.Minute)
	svc, err := auth.New(auth.Deps{
		Users: e.users, Sessions: e.sessions, Refresh: e.refresh, Tokens: e.tokens,
		Mailer: e.mailer, Limiter: e.limiter, Hasher: h, Access: e.issuer,
	}, auth.DefaultConfig(), auth.WithClock(e.clock), auth.WithLogger(slog.New(slog.NewJSONHandler(e.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))))
	if err != nil {
		t.Fatal(err)
	}
	e.svc = svc
	return e
}

func TestRegisterVerifyLoginRefreshLogoutWithRealHashing(t *testing.T) {
	e := realEnv(t, 5)
	e.signUp(t, testMail, goodPW)
	tk := e.login(t)
	next, err := e.svc.Refresh(ctx, tk.RefreshToken, ci)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Authenticate(ctx, next.AccessToken); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Logout(ctx, next.SessionID, ci); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Authenticate(ctx, next.AccessToken); !errors.Is(err, auth.ErrInvalidToken) {
		t.Fatal("access token survived logout")
	}
	if _, err := e.svc.Login(ctx, testMail, "wrong wrong wrong wrong", ci); err != auth.ErrInvalidCredentials {
		t.Fatal(err)
	}
}

// Rough, not exact: unknown-user and wrong-password logins should cost about the same,
// because each runs one real Argon2id computation. A missing dummy hash would make
// unknown users orders of magnitude faster, and this test would catch that.
func TestLoginTimingDoesNotRevealWhetherTheAccountExists(t *testing.T) {
	if testing.Short() {
		t.Skip("timing check runs real Argon2id")
	}
	e := realEnv(t, 1000)
	e.signUp(t, testMail, goodPW)

	const n = 7
	var known, unknown []time.Duration
	for i := 0; i < n; i++ {
		t0 := time.Now()
		_, _ = e.svc.Login(ctx, testMail, "wrong wrong wrong wrong", ci)
		known = append(known, time.Since(t0))

		t0 = time.Now()
		_, _ = e.svc.Login(ctx, fmt.Sprintf("ghost%d@example.com", i), "wrong wrong wrong wrong", ci)
		unknown = append(unknown, time.Since(t0))
	}
	k, u := median(known), median(unknown)
	ratio := float64(u) / float64(k)
	t.Logf("wrong password %s, unknown user %s, ratio %.2f", k, u, ratio)
	if ratio < 0.5 || ratio > 2 {
		t.Fatalf("timing differs too much to be a coincidence: %s vs %s", k, u)
	}
}

func median(d []time.Duration) time.Duration {
	s := slices.Clone(d)
	slices.Sort(s)
	return s[len(s)/2]
}

func TestLogsNeverContainSecrets(t *testing.T) {
	e := realEnv(t, 5)
	_ = e.svc.Register(ctx, testMail, goodPW, ci)
	verifyToken := e.mailer.Sent()[0].Token
	_ = e.svc.VerifyEmail(ctx, verifyToken, ci)
	_ = e.svc.Register(ctx, testMail, goodPW, ci) // duplicate
	tk := e.login(t)
	_, _ = e.svc.Login(ctx, testMail, "wrong wrong wrong wrong", ci)
	_, _ = e.svc.Login(ctx, "ghost@example.com", "another wrong password", ci)
	next, _ := e.svc.Refresh(ctx, tk.RefreshToken, ci)
	_, _ = e.svc.Refresh(ctx, tk.RefreshToken, ci) // reuse
	_ = e.svc.Logout(ctx, next.SessionID, ci)

	u, _ := e.users.ByEmail(ctx, testMail)
	logs := e.logs.String()
	if logs == "" {
		t.Fatal("nothing was logged")
	}
	secrets := map[string]string{
		"password": goodPW, "wrong password": "wrong wrong wrong wrong", "other wrong password": "another wrong password",
		"email": testMail, "unknown email": "ghost@example.com", "password hash": u.PasswordHash,
		"verification token": verifyToken, "access token": tk.AccessToken, "refresh token": tk.RefreshToken,
		"rotated refresh token": next.RefreshToken, "rotated access token": next.AccessToken,
	}
	for name, s := range secrets {
		if strings.Contains(logs, s) {
			t.Errorf("logs contain the %s", name)
		}
	}
}
