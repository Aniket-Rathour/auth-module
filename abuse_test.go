package auth_test

import (
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	auth "github.com/Aniket-Rathour/auth-module"
	"github.com/Aniket-Rathour/auth-module/authtest"
	"github.com/Aniket-Rathour/auth-module/metrics"
	"github.com/Aniket-Rathour/auth-module/ratelimit"
	"github.com/Aniket-Rathour/auth-module/redact"
)

type attackEnv struct {
	*env
	audit *authtest.Auditor
	reg   *metrics.Registry
}

// newAttackEnv wires the real limiter, the metrics auditor and the redacting logger.
func newAttackEnv(t *testing.T) *attackEnv {
	t.Helper()
	e := newEnv(t)
	lim, err := ratelimit.New(ratelimit.DefaultConfig(), e.clock)
	if err != nil {
		t.Fatal(err)
	}
	a := &attackEnv{env: e, audit: authtest.NewAuditor(), reg: metrics.NewRegistry()}
	logs := slog.New(redact.NewHandler(slog.NewJSONHandler(e.logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	svc, err := auth.New(auth.Deps{Users: e.users, Sessions: e.sessions, Refresh: e.refresh, Tokens: e.tokens,
		Mailer: e.mailer, Limiter: lim, Hasher: e.hasher, Access: e.issuer}, auth.DefaultConfig(),
		auth.WithClock(e.clock), auth.WithPurger(e.users), auth.WithLogger(logs),
		auth.WithAuditor(auth.MultiAuditor(a.audit, metrics.NewAuditor(a.reg))))
	if err != nil {
		t.Fatal(err)
	}
	e.svc = svc
	return a
}

func (a *attackEnv) metrics(t *testing.T) string {
	var b strings.Builder
	if err := a.reg.Write(&b); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// A fake attacker guesses a password, replays a stolen refresh token and floods reset requests.
// The audit trail, the counters the alerts use and the logs must tell the story, and no secret may be in any of them.
func TestFakeAttackProducesTheRightAuditEventsAndMetrics(t *testing.T) {
	a := newAttackEnv(t)
	attacker := auth.ClientInfo{IP: "198.51.100.7", UserAgent: "python-requests/2.31"}
	owner := auth.ClientInfo{IP: "203.0.113.50", UserAgent: "Mozilla/5.0"}
	a.signUp(t, testMail, goodPW)

	// 1. Password guessing: six wrong guesses are slow-walked, then the account key is blocked.
	var lastErr error
	for i := 0; i < 8; i++ {
		_, lastErr = a.svc.Login(ctx, testMail, fmt.Sprintf("guess number %d of many", i), attacker)
	}
	var rl *auth.RateLimitedError
	if !errors.As(lastErr, &rl) || rl.RetryAfter != 30*time.Second {
		t.Fatalf("attacker not slowed down: %v", lastErr)
	}
	if _, err := a.svc.Login(ctx, testMail, goodPW, owner); !errors.Is(err, auth.ErrRateLimited) {
		t.Fatalf("the account key should block even the right password for now: %v", err)
	}
	a.clock.Advance(31 * time.Second)
	tk, err := a.svc.Login(ctx, testMail, goodPW, owner)
	if err != nil {
		t.Fatalf("the real owner is locked out for good: %v", err)
	}

	// 2. Token theft: the thief replays the old refresh token after the owner's app rotated it.
	if _, err := a.svc.Refresh(ctx, tk.RefreshToken, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := a.svc.Refresh(ctx, tk.RefreshToken, attacker); !errors.Is(err, auth.ErrTokenReuse) {
		t.Fatalf("got %v", err)
	}

	// 3. Reset flood against the victim from many addresses: three emails go out, then the address is throttled.
	for i := 0; i < 6; i++ {
		_ = a.svc.RequestPasswordReset(ctx, testMail, auth.ClientInfo{IP: fmt.Sprintf("192.0.2.%d", i+1), UserAgent: "bot"})
	}

	// --- audit events
	count := func(typ auth.EventType) int { return len(a.audit.Of(typ)) }
	for typ, want := range map[auth.EventType]int{
		auth.EventLoginFailed: 6, auth.EventRateLimited: 2 + 1 + 3, // 2 guesses + the owner's early try + 3 reset requests
		auth.EventLoginOK: 1, auth.EventRefreshReuse: 1, auth.EventResetRequested: 3,
	} {
		if got := count(typ); got != want {
			t.Errorf("%s events: %d, want %d", typ, got, want)
		}
	}
	reuse := a.audit.Of(auth.EventRefreshReuse)[0]
	if reuse.IP != attacker.IP || reuse.UserAgent != attacker.UserAgent || reuse.UserID == "" || reuse.SessionID != tk.SessionID {
		t.Errorf("reuse event does not identify the culprit and the victim: %+v", reuse)
	}
	for _, e := range a.audit.Events() {
		if e.Time.IsZero() || e.Time.Location() != time.UTC {
			t.Errorf("%s event time is not set in UTC: %v", e.Type, e.Time)
		}
		blob := fmt.Sprintf("%+v", e)
		for _, secret := range []string{goodPW, "guess number", testMail, tk.RefreshToken, tk.AccessToken} {
			if strings.Contains(blob, secret) {
				t.Errorf("%s event contains a secret: %s", e.Type, blob)
			}
		}
	}
	for _, e := range a.audit.Of(auth.EventLoginFailed) {
		if e.Reason != "wrong_password" || e.IP != attacker.IP || e.UserID == "" {
			t.Errorf("failed login event: %+v", e)
		}
	}

	// --- metrics, as the alert rules read them
	out := a.metrics(t)
	for _, want := range []string{
		`auth_login_total{result="failed"} 6`, `auth_login_total{result="ok"} 1`,
		`auth_login_failures_total{reason="wrong_password"} 6`,
		"auth_refresh_reuse_total 1", "auth_reset_emails_total 3",
		`auth_rate_limited_total{scope="login"} 3`, `auth_rate_limited_total{scope="reset"} 3`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("metrics lack %q:\n%s", want, out)
		}
	}

	// --- logs: the story is there, the secrets are not
	logs := a.logs.String()
	for _, want := range []string{`"event":"login_failed"`, `"event":"refresh_reuse"`, `"event":"rate_limited"`, `"event":"reset_requested"`, `"ip":"198.51.100.7"`} {
		if !strings.Contains(logs, want) {
			t.Errorf("logs lack %s", want)
		}
	}
	for _, secret := range []string{goodPW, "guess number", testMail, tk.RefreshToken, tk.AccessToken} {
		if strings.Contains(logs, secret) {
			t.Errorf("logs contain %q", secret)
		}
	}
}

func TestRecordEventLetsTheHostReportRoleChanges(t *testing.T) {
	a := newAttackEnv(t)
	a.svc.RecordEvent(ctx, auth.Event{Type: auth.EventRoleChanged, UserID: "u1", IP: "203.0.113.1", Reason: "granted_editor"})
	evs := a.audit.Of(auth.EventRoleChanged)
	if len(evs) != 1 || evs[0].Time.IsZero() || evs[0].Reason != "granted_editor" {
		t.Fatalf("%+v", evs)
	}
	if !strings.Contains(a.metrics(t), `auth_events_total{type="role_changed"} 1`) || !strings.Contains(a.logs.String(), `"event":"role_changed"`) {
		t.Error("custom event did not reach metrics and logs")
	}
}

func TestEventTimesAreStoredInUTC(t *testing.T) {
	a := newAttackEnv(t)
	ist := time.FixedZone("IST", 5*3600+1800)
	local := time.Date(2030, 6, 1, 12, 0, 0, 0, ist)
	a.svc.RecordEvent(ctx, auth.Event{Type: auth.EventLogout, Time: local})
	got := a.audit.Of(auth.EventLogout)[0].Time
	if got.Location() != time.UTC || !got.Equal(local) || got.Hour() != 6 {
		t.Fatalf("%v", got)
	}
}

func TestAFailingAuditorNeverBreaksTheOperation(t *testing.T) {
	a := newAttackEnv(t)
	a.audit.Err = errors.New("audit database down")
	a.signUp(t, testMail, goodPW)
	if _, err := a.svc.Login(ctx, testMail, goodPW, ci); err != nil {
		t.Fatalf("login failed because auditing failed: %v", err)
	}
	if !strings.Contains(a.logs.String(), "audit event not recorded") {
		t.Error("audit failure was not logged")
	}
}

func TestMultiAuditorReportsEveryError(t *testing.T) {
	a, b := authtest.NewAuditor(), authtest.NewAuditor()
	a.Err, b.Err = errors.New("first"), errors.New("second")
	err := auth.MultiAuditor(a, b).Record(ctx, auth.Event{Type: auth.EventLoginOK})
	if err == nil || !strings.Contains(err.Error(), "first") || !strings.Contains(err.Error(), "second") {
		t.Fatalf("%v", err)
	}
	if len(a.Events()) != 1 || len(b.Events()) != 1 {
		t.Error("one failing auditor stopped the other")
	}
}
