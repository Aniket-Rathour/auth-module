package auth_test

import (
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	auth "github.com/Aniket-Rathour/auth-module"
)

func loggedIn(t testing.TB) (*env, auth.Tokens) {
	e := newEnv(t)
	e.signUp(t, testMail, goodPW)
	return e, e.login(t)
}

func TestRefreshRotatesTheToken(t *testing.T) {
	e, first := loggedIn(t)
	e.clock.Advance(time.Minute)

	second, err := e.svc.Refresh(ctx, first.RefreshToken, ci)
	if err != nil {
		t.Fatal(err)
	}
	if second.RefreshToken == first.RefreshToken || second.AccessToken == first.AccessToken {
		t.Fatal("tokens were not replaced")
	}
	if second.SessionID != first.SessionID {
		t.Error("rotation must stay inside the same session")
	}
	if _, err := e.svc.Authenticate(ctx, second.AccessToken); err != nil {
		t.Errorf("new access token refused: %v", err)
	}
	// The new refresh token works too, so a client can keep going indefinitely (until the session cap).
	if _, err := e.svc.Refresh(ctx, second.RefreshToken, ci); err != nil {
		t.Errorf("second rotation: %v", err)
	}
}

func TestReusedRefreshTokenRevokesTheWholeSession(t *testing.T) {
	e, first := loggedIn(t)
	second, err := e.svc.Refresh(ctx, first.RefreshToken, ci)
	if err != nil {
		t.Fatal(err)
	}

	// An attacker (or a confused client) replays the old token.
	_, err = e.svc.Refresh(ctx, first.RefreshToken, ci)
	if !errors.Is(err, auth.ErrTokenReuse) {
		t.Fatalf("got %v", err)
	}
	if !errors.Is(err, auth.ErrInvalidToken) {
		t.Error("reuse should also match ErrInvalidToken for transports that only check that")
	}

	// Everything the family had is dead: the newest refresh token and the newest access token.
	if _, err := e.svc.Refresh(ctx, second.RefreshToken, ci); !errors.Is(err, auth.ErrInvalidToken) {
		t.Errorf("the legitimate newest refresh token survived the revocation: %v", err)
	}
	if _, err := e.svc.Authenticate(ctx, second.AccessToken); !errors.Is(err, auth.ErrInvalidToken) {
		t.Errorf("access token survived the revocation: %v", err)
	}
	logs := e.logs.String()
	if !strings.Contains(logs, `"event":"refresh_reuse"`) {
		t.Error("reuse raised no alert event")
	}
}

func TestReuseOnOneDeviceLeavesOtherSessionsAlone(t *testing.T) {
	e, a := loggedIn(t)
	b := e.login(t)
	_, _ = e.svc.Refresh(ctx, a.RefreshToken, ci)
	_, _ = e.svc.Refresh(ctx, a.RefreshToken, ci) // reuse on device A
	if _, err := e.svc.Authenticate(ctx, b.AccessToken); err != nil {
		t.Errorf("device B was logged out by device A's problem: %v", err)
	}
}

func TestRefreshRejectsUnknownAndEmptyTokens(t *testing.T) {
	e, _ := loggedIn(t)
	for _, raw := range []string{"", "nonsense", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"} {
		if _, err := e.svc.Refresh(ctx, raw, ci); !errors.Is(err, auth.ErrInvalidToken) || errors.Is(err, auth.ErrTokenReuse) {
			t.Errorf("%q: %v", raw, err)
		}
	}
}

func TestRefreshTokenExpires(t *testing.T) {
	e, tk := loggedIn(t)
	e.clock.Advance(7*24*time.Hour + time.Second)
	if _, err := e.svc.Refresh(ctx, tk.RefreshToken, ci); !errors.Is(err, auth.ErrInvalidToken) {
		t.Fatalf("got %v", err)
	}
}

func TestSlidingRefreshStopsAtTheAbsoluteSessionCap(t *testing.T) {
	e, tk := loggedIn(t)
	// Keep refreshing every 6 days. Each token is fine on its own, but the session ends at day 30.
	var err error
	for day := 6; day <= 30; day += 6 {
		e.clock.Advance(6 * 24 * time.Hour)
		tk, err = e.svc.Refresh(ctx, tk.RefreshToken, ci)
		if day < 30 && err != nil {
			t.Fatalf("day %d: %v", day, err)
		}
	}
	if !errors.Is(err, auth.ErrInvalidToken) {
		t.Fatalf("session outlived its cap: %v", err)
	}
}

func TestRefreshTokenNeverOutlivesItsSession(t *testing.T) {
	e, tk := loggedIn(t)
	e.clock.Advance(29 * 24 * time.Hour) // one day left on the session
	next, err := e.svc.Refresh(ctx, tk.RefreshToken, ci)
	if err == nil && next.RefreshExpiresAt.After(start.Add(30*24*time.Hour)) {
		t.Fatalf("refresh token expires %s, after the session", next.RefreshExpiresAt)
	}
}

func TestRefreshAfterLogoutFails(t *testing.T) {
	e, tk := loggedIn(t)
	if err := e.svc.Logout(ctx, tk.SessionID, ci); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Refresh(ctx, tk.RefreshToken, ci); !errors.Is(err, auth.ErrInvalidToken) {
		t.Fatalf("got %v", err)
	}
}

func TestRefreshRefusesALockedAccountAndEndsItsSession(t *testing.T) {
	e, tk := loggedIn(t)
	u, _ := e.users.ByEmail(ctx, testMail)
	_ = e.users.Modify(u.ID, func(u *auth.User) { u.Status = auth.StatusLocked })
	if _, err := e.svc.Refresh(ctx, tk.RefreshToken, ci); !errors.Is(err, auth.ErrInvalidToken) {
		t.Fatalf("got %v", err)
	}
	if _, err := e.svc.Authenticate(ctx, tk.AccessToken); !errors.Is(err, auth.ErrInvalidToken) {
		t.Error("the locked account's access token still works")
	}
}

func TestConcurrentRefreshWithOneTokenNeverYieldsTwoSessions(t *testing.T) {
	e, tk := loggedIn(t)
	const n = 16
	var wg sync.WaitGroup
	results := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := e.svc.Refresh(ctx, tk.RefreshToken, ci)
			results <- err
		}()
	}
	wg.Wait()
	close(results)

	ok, reuse := 0, 0
	for err := range results {
		switch {
		case err == nil:
			ok++
		case errors.Is(err, auth.ErrTokenReuse):
			reuse++
		}
	}
	// One caller may win the race, but the losers trip reuse detection, which revokes the
	// session: so the winner's tokens can be dead on arrival. What must never happen is two winners.
	if ok > 1 || reuse < n-1 {
		t.Fatalf("%d succeeded, %d detected reuse", ok, reuse)
	}
	if _, err := e.svc.Authenticate(ctx, tk.AccessToken); !errors.Is(err, auth.ErrInvalidToken) {
		t.Error("session survived a refresh race")
	}
}

func TestAuthenticateRejectsBadAccessTokens(t *testing.T) {
	e, tk := loggedIn(t)
	for name, raw := range map[string]string{"empty": "", "junk": "a.b.c", "a refresh token": tk.RefreshToken} {
		if _, err := e.svc.Authenticate(ctx, raw); err != auth.ErrInvalidToken {
			t.Errorf("%s: %v", name, err)
		}
	}
	e.clock.Advance(11 * time.Minute)
	if _, err := e.svc.Authenticate(ctx, tk.AccessToken); err != auth.ErrInvalidToken {
		t.Errorf("expired access token: %v", err)
	}
}

func TestLogoutRevokesAccessTokenAtOnce(t *testing.T) {
	e, tk := loggedIn(t)
	if _, err := e.svc.Authenticate(ctx, tk.AccessToken); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Logout(ctx, tk.SessionID, ci); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Authenticate(ctx, tk.AccessToken); err != auth.ErrInvalidToken {
		t.Fatalf("access token outlived logout: %v", err)
	}
	if err := e.svc.Logout(ctx, tk.SessionID, ci); err != nil {
		t.Errorf("second logout: %v", err)
	}
	if err := e.svc.Logout(ctx, "no-such-session", ci); err != nil {
		t.Errorf("logout of unknown session: %v", err)
	}
}

func TestAuthenticateCarriesRolesFromTheAccount(t *testing.T) {
	e := newEnv(t)
	id := e.signUp(t, testMail, goodPW)
	_ = e.users.Modify(id, func(u *auth.User) { u.Roles = []string{"member", "editor"} })
	p, err := e.svc.Authenticate(ctx, e.login(t).AccessToken)
	if err != nil || len(p.Roles) != 2 || p.Roles[1] != "editor" {
		t.Fatalf("%+v %v", p, err)
	}
}

func TestConfirmPasswordStepUp(t *testing.T) {
	e, tk := loggedIn(t)
	p, _ := e.svc.Authenticate(ctx, tk.AccessToken)

	if err := e.svc.ConfirmPassword(ctx, p.UserID, goodPW, ci); err != nil {
		t.Fatalf("right password refused: %v", err)
	}
	for name, c := range map[string][2]string{
		"wrong password": {p.UserID, "wrong wrong wrong wrong"},
		"unknown user":   {"no-such-id", goodPW},
		"empty":          {p.UserID, ""},
	} {
		if err := e.svc.ConfirmPassword(ctx, c[0], c[1], auth.ClientInfo{IP: "198.51.100." + name[:1]}); err != auth.ErrInvalidCredentials {
			t.Errorf("%s: %v", name, err)
		}
	}
	_ = e.users.Modify(p.UserID, func(u *auth.User) { u.Status = auth.StatusLocked })
	if err := e.svc.ConfirmPassword(ctx, p.UserID, goodPW, ci); err != auth.ErrInvalidCredentials {
		t.Errorf("locked account passed step-up: %v", err)
	}
}

func TestConfirmPasswordIsRateLimited(t *testing.T) {
	e, tk := loggedIn(t)
	p, _ := e.svc.Authenticate(ctx, tk.AccessToken)
	for i := 0; i < 5; i++ {
		_ = e.svc.ConfirmPassword(ctx, p.UserID, "wrong wrong wrong wrong", ci)
	}
	if err := e.svc.ConfirmPassword(ctx, p.UserID, goodPW, ci); !errors.Is(err, auth.ErrRateLimited) {
		t.Fatalf("a session thief could keep guessing the password: %v", err)
	}
}
