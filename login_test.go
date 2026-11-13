package auth_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	auth "github.com/Aniket-Rathour/auth-module"
)

func TestLoginSucceedsEndToEndAgainstFakeStores(t *testing.T) {
	e := newEnv(t)
	id := e.signUp(t, testMail, goodPW)

	tk, err := e.svc.Login(ctx, " ALICE@example.com", goodPW, ci)
	if err != nil {
		t.Fatal(err)
	}
	if tk.AccessToken == "" || len(tk.RefreshToken) != 43 || tk.SessionID == "" {
		t.Fatalf("incomplete tokens: %+v", tk)
	}
	p, err := e.svc.Authenticate(ctx, tk.AccessToken)
	if err != nil || p.UserID != id || p.SessionID != tk.SessionID {
		t.Fatalf("access token does not identify the user: %+v %v", p, err)
	}
}

func TestLoginRecordsSessionDetails(t *testing.T) {
	e := newEnv(t)
	e.signUp(t, testMail, goodPW)
	tk := e.login(t)

	sess, err := e.sessions.ByID(ctx, tk.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	if sess.IP != ci.IP || sess.UserAgent != ci.UserAgent || sess.Device != ci.Device || sess.FamilyID == "" || sess.Revoked() {
		t.Errorf("session row: %+v", sess)
	}
	if !sess.CreatedAt.Equal(start) || !sess.ExpiresAt.Equal(start.Add(30*24*time.Hour)) {
		t.Errorf("session times: %s .. %s", sess.CreatedAt, sess.ExpiresAt)
	}
}

func TestEveryLoginFailureIsTheSameError(t *testing.T) {
	e := newEnv(t)
	e.signUp(t, testMail, goodPW)
	mk := func(email string, st auth.Status) {
		_ = e.svc.Register(ctx, email, goodPW, ci)
		u, _ := e.users.ByEmail(ctx, email)
		_ = e.users.Modify(u.ID, func(u *auth.User) { u.Status = st })
	}
	mk("locked@example.com", auth.StatusLocked)
	mk("deleted@example.com", auth.StatusDeleted)
	mk("unverified@example.com", auth.StatusUnverified)

	cases := map[string][2]string{
		"wrong password":   {testMail, "not the password at all"},
		"unknown user":     {"nobody@example.com", goodPW},
		"invalid email":    {"not an email", goodPW},
		"empty everything": {"", ""},
		"locked":           {"locked@example.com", goodPW},
		"deleted":          {"deleted@example.com", goodPW},
		"unverified":       {"unverified@example.com", goodPW},
	}
	n := 0
	for name, c := range cases {
		n++ // a different client each time, so the rate limiter stays out of this test
		tk, err := e.svc.Login(ctx, c[0], c[1], auth.ClientInfo{IP: fmt.Sprintf("192.0.2.%d", n)})
		if err != auth.ErrInvalidCredentials { // identical value, not just similar text
			t.Errorf("%s: got %v", name, err)
		}
		if tk != (auth.Tokens{}) {
			t.Errorf("%s: tokens leaked with the error", name)
		}
	}
}

func TestLoginFailureReasonsAreLoggedNotReturned(t *testing.T) {
	e := newEnv(t)
	e.signUp(t, testMail, goodPW)
	_, _ = e.svc.Login(ctx, testMail, "wrong wrong wrong wrong", ci)
	_, _ = e.svc.Login(ctx, "nobody@example.com", goodPW, ci)
	logs := e.logs.String()
	for _, want := range []string{`"reason":"wrong_password"`, `"reason":"unknown_user"`, `"event":"login_failed"`} {
		if !strings.Contains(logs, want) {
			t.Errorf("log lacks %s", want)
		}
	}
}

func TestLoginRunsAPasswordCheckEvenWhenTheAccountIsMissing(t *testing.T) {
	e := newEnv(t)
	e.signUp(t, testMail, goodPW)

	_, _ = e.svc.Login(ctx, "nobody@example.com", goodPW, ci)
	_, _ = e.svc.Login(ctx, "not an email", goodPW, ci)
	if n := e.hasher.Dummies.Load(); n != 2 {
		t.Errorf("dummy hash ran %d times, want 2", n)
	}

	before := e.hasher.Verifies.Load()
	u, _ := e.users.ByEmail(ctx, testMail)
	_ = e.users.Modify(u.ID, func(u *auth.User) { u.Status = auth.StatusLocked })
	_, _ = e.svc.Login(ctx, testMail, goodPW, ci)
	if e.hasher.Verifies.Load() != before+1 {
		t.Error("a locked account skipped the hash check, which makes it faster than the rest")
	}
}

func TestLoginBlocksAfterTooManyFailuresPerAccount(t *testing.T) {
	e := newEnv(t)
	e.signUp(t, testMail, goodPW)

	for i := 0; i < 5; i++ { // from five different addresses, so only the account key trips
		c := auth.ClientInfo{IP: fmt.Sprintf("198.51.100.%d", i)}
		if _, err := e.svc.Login(ctx, testMail, "wrong wrong wrong wrong", c); err != auth.ErrInvalidCredentials {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	// Even the right password is refused now, with a wait time.
	_, err := e.svc.Login(ctx, testMail, goodPW, auth.ClientInfo{IP: "198.51.100.99"})
	var rl *auth.RateLimitedError
	if !errors.Is(err, auth.ErrRateLimited) || !errors.As(err, &rl) || rl.RetryAfter <= 0 {
		t.Fatalf("got %v", err)
	}
	if errors.Is(err, auth.ErrInvalidCredentials) {
		t.Error("rate limit must be distinguishable from bad credentials")
	}

	e.clock.Advance(15*time.Minute + time.Second)
	if _, err := e.svc.Login(ctx, testMail, goodPW, ci); err != nil {
		t.Fatalf("still blocked after the window: %v", err)
	}
}

func TestLoginBlocksAfterTooManyFailuresPerIPAcrossAccounts(t *testing.T) {
	e := newEnv(t)
	e.signUp(t, testMail, goodPW)
	for i := 0; i < 5; i++ { // one IP guessing at many different, unknown accounts
		_, _ = e.svc.Login(ctx, fmt.Sprintf("ghost%d@example.com", i), goodPW, ci)
	}
	if _, err := e.svc.Login(ctx, testMail, goodPW, ci); !errors.Is(err, auth.ErrRateLimited) {
		t.Fatalf("got %v", err)
	}
}

func TestLimitedAttemptsDoNotReachThePasswordCheck(t *testing.T) {
	e := newEnv(t)
	for i := 0; i < 5; i++ {
		_, _ = e.svc.Login(ctx, testMail, goodPW, ci)
	}
	before := e.hasher.Verifies.Load() + e.hasher.Dummies.Load()
	_, _ = e.svc.Login(ctx, testMail, goodPW, ci)
	if e.hasher.Verifies.Load()+e.hasher.Dummies.Load() != before {
		t.Error("a blocked client still made the server do hashing work")
	}
}

func TestSuccessfulLoginClearsTheAccountFailureCount(t *testing.T) {
	e := newEnv(t)
	e.signUp(t, testMail, goodPW)
	for round := 0; round < 3; round++ { // 4 failures, then a success, three times: never blocked
		for i := 0; i < 4; i++ {
			c := auth.ClientInfo{IP: fmt.Sprintf("192.0.2.%d", round*10+i)}
			_, _ = e.svc.Login(ctx, testMail, "wrong wrong wrong wrong", c)
		}
		if _, err := e.svc.Login(ctx, testMail, goodPW, auth.ClientInfo{IP: fmt.Sprintf("192.0.2.%d", round*10+9)}); err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
	}
}

func TestLoginFailsClosedWhenTheLimiterBreaks(t *testing.T) {
	e := newEnv(t)
	e.signUp(t, testMail, goodPW)
	e.limiter.Err = errors.New("redis down")
	tk, err := e.svc.Login(ctx, testMail, goodPW, ci)
	if err == nil || errors.Is(err, auth.ErrInvalidCredentials) || tk != (auth.Tokens{}) {
		t.Fatalf("login went ahead without a limiter: %v", err)
	}
}

func TestLoginUpgradesOutdatedPasswordHash(t *testing.T) {
	e := newEnv(t)
	id := e.signUp(t, testMail, goodPW)
	_ = e.users.Modify(id, func(u *auth.User) { u.PasswordHash = e.hasher.LegacyHash(goodPW) })

	e.login(t)
	u, _ := e.users.ByID(ctx, id)
	if e.hasher.NeedsRehash(u.PasswordHash) {
		t.Fatalf("hash not upgraded: %q", u.PasswordHash)
	}
	e.login(t) // and the upgraded hash still works
}

func TestLoginAsksForSecondFactorWhenEnabled(t *testing.T) {
	e := newEnv(t)
	id := e.signUp(t, testMail, goodPW)
	_ = e.users.Modify(id, func(u *auth.User) { u.MFAEnabled = true })

	tk, err := e.svc.Login(ctx, testMail, goodPW, ci)
	if !errors.Is(err, auth.ErrMFARequired) || tk != (auth.Tokens{}) {
		t.Fatalf("got %v, %+v", err, tk)
	}
	if len(e.sessions.All()) != 0 {
		t.Error("a session was created before the second factor")
	}
	if _, err := e.svc.Login(ctx, testMail, "wrong wrong wrong wrong", ci); err != auth.ErrInvalidCredentials {
		t.Error("a wrong password must not reveal that MFA is enabled")
	}
}

func TestEachLoginIsItsOwnSession(t *testing.T) {
	e := newEnv(t)
	e.signUp(t, testMail, goodPW)
	a, b := e.login(t), e.login(t)
	if a.SessionID == b.SessionID || a.RefreshToken == b.RefreshToken {
		t.Fatal("two logins share a session")
	}
	_ = e.svc.Logout(ctx, a.SessionID, ci)
	if _, err := e.svc.Authenticate(ctx, b.AccessToken); err != nil {
		t.Errorf("logging out one device ended the other: %v", err)
	}
}
