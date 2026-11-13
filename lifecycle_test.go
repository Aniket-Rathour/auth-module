package auth_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	auth "github.com/Aniket-Rathour/auth-module"
	"github.com/Aniket-Rathour/auth-module/authtest"
	"github.com/Aniket-Rathour/auth-module/password"
)

const (
	newPW     = "a completely different passphrase"
	otherMail = "alice2@example.com"
)

func (e *env) last(t testing.TB, kind string) authtest.Sent {
	t.Helper()
	m := e.mailer.Of(kind)
	if len(m) == 0 {
		t.Fatalf("no %q email was sent", kind)
	}
	return m[len(m)-1]
}

func (e *env) userID(t testing.TB, email string) string {
	t.Helper()
	u, err := e.users.ByEmail(ctx, email)
	if err != nil {
		t.Fatal(err)
	}
	return u.ID
}

// ---- resend verification

func TestResendVerificationSendsAFreshWorkingLink(t *testing.T) {
	e := newEnv(t)
	_ = e.svc.Register(ctx, testMail, goodPW, ci)
	if err := e.svc.ResendVerification(ctx, " ALICE@example.com", ci); err != nil {
		t.Fatal(err)
	}
	if n := len(e.mailer.Of(authtest.KindVerify)); n != 2 {
		t.Fatalf("%d verification emails", n)
	}
	if err := e.svc.VerifyEmail(ctx, e.last(t, authtest.KindVerify).Token, ci); err != nil {
		t.Fatalf("resent link does not work: %v", err)
	}
}

func TestResendVerificationAnswersTheSameForEveryAddress(t *testing.T) {
	e := newEnv(t)
	e.signUp(t, testMail, goodPW) // active: nothing to verify
	_ = e.svc.Register(ctx, "pending@example.com", goodPW, ci)
	before := len(e.mailer.Sent())

	for _, addr := range []string{testMail, "nobody@example.com"} {
		if err := e.svc.ResendVerification(ctx, addr, ci); err != nil {
			t.Errorf("%s: %v", addr, err)
		}
	}
	if len(e.mailer.Sent()) != before {
		t.Error("an email went out for an address with nothing to verify")
	}
	if err := e.svc.ResendVerification(ctx, "pending@example.com", ci); err != nil {
		t.Fatal(err)
	}
	if len(e.mailer.Sent()) != before+1 {
		t.Error("the unverified account got nothing")
	}
	if err := e.svc.ResendVerification(ctx, "not an email", ci); !errors.Is(err, auth.ErrInvalidEmail) {
		t.Errorf("bad format: %v", err)
	}
}

func TestResendVerificationIsRateLimitedEvenForUnknownAddresses(t *testing.T) {
	e := newEnv(t)
	for i := 0; i < 5; i++ {
		_ = e.svc.ResendVerification(ctx, "ghost@example.com", auth.ClientInfo{IP: fmt.Sprintf("198.51.100.%d", i)})
	}
	err := e.svc.ResendVerification(ctx, "ghost@example.com", auth.ClientInfo{IP: "198.51.100.99"})
	if !errors.Is(err, auth.ErrRateLimited) {
		t.Fatalf("got %v", err)
	}
	// Per IP as well: one client cycling through addresses.
	e = newEnv(t)
	for i := 0; i < 5; i++ {
		_ = e.svc.ResendVerification(ctx, fmt.Sprintf("ghost%d@example.com", i), ci)
	}
	if err := e.svc.ResendVerification(ctx, "another@example.com", ci); !errors.Is(err, auth.ErrRateLimited) {
		t.Fatalf("per-IP: %v", err)
	}
}

// ---- password reset

func TestPasswordResetRequestAnswersTheSameForEveryAddress(t *testing.T) {
	e := newEnv(t)
	e.signUp(t, testMail, goodPW)
	_ = e.svc.Register(ctx, "unverified@example.com", goodPW, ci)
	_ = e.svc.Register(ctx, "locked@example.com", goodPW, ci)
	_ = e.users.Modify(e.userID(t, "locked@example.com"), func(u *auth.User) { u.Status = auth.StatusLocked })

	for _, addr := range []string{"nobody@example.com", "unverified@example.com", "locked@example.com"} {
		if err := e.svc.RequestPasswordReset(ctx, addr, auth.ClientInfo{IP: "192.0.2." + addr[:3]}); err != nil {
			t.Errorf("%s: %v", addr, err)
		}
	}
	if n := len(e.mailer.Of(authtest.KindReset)); n != 0 {
		t.Fatalf("%d reset emails went to addresses that cannot reset", n)
	}
	if err := e.svc.RequestPasswordReset(ctx, testMail, ci); err != nil {
		t.Fatal(err)
	}
	if m := e.last(t, authtest.KindReset); m.To != testMail || len(m.Token) != 43 {
		t.Fatalf("%+v", m)
	}
	if err := e.svc.RequestPasswordReset(ctx, "nope", ci); !errors.Is(err, auth.ErrInvalidEmail) {
		t.Errorf("bad format: %v", err)
	}
}

func TestPasswordResetRequestIsRateLimitedAndSurvivesMailFailure(t *testing.T) {
	e := newEnv(t)
	e.signUp(t, testMail, goodPW)
	e.mailer.Err = errors.New("smtp down")
	if err := e.svc.RequestPasswordReset(ctx, testMail, ci); err != nil {
		t.Fatalf("mail failure leaked: %v", err)
	}
	e.mailer.Err = nil
	for i := 0; i < 4; i++ {
		_ = e.svc.RequestPasswordReset(ctx, testMail, auth.ClientInfo{IP: fmt.Sprintf("203.0.113.%d", i)})
	}
	if err := e.svc.RequestPasswordReset(ctx, testMail, auth.ClientInfo{IP: "203.0.113.99"}); !errors.Is(err, auth.ErrRateLimited) {
		t.Fatalf("reset emails can be sent without limit: %v", err)
	}
}

func TestPasswordResetEndToEndRevokesEverySession(t *testing.T) {
	e := newEnv(t)
	e.signUp(t, testMail, goodPW)
	phone, laptop := e.login(t), e.login(t)

	_ = e.svc.RequestPasswordReset(ctx, testMail, ci)
	tok := e.last(t, authtest.KindReset).Token
	if err := e.svc.ConfirmPasswordReset(ctx, tok, newPW, ci); err != nil {
		t.Fatal(err)
	}

	if _, err := e.svc.Login(ctx, testMail, goodPW, ci); err != auth.ErrInvalidCredentials {
		t.Errorf("old password still works: %v", err)
	}
	if _, err := e.svc.Login(ctx, testMail, newPW, ci); err != nil {
		t.Errorf("new password refused: %v", err)
	}
	for name, tk := range map[string]auth.Tokens{"phone": phone, "laptop": laptop} {
		if _, err := e.svc.Authenticate(ctx, tk.AccessToken); !errors.Is(err, auth.ErrInvalidToken) {
			t.Errorf("%s access token survived the reset", name)
		}
		if _, err := e.svc.Refresh(ctx, tk.RefreshToken, ci); !errors.Is(err, auth.ErrInvalidToken) {
			t.Errorf("%s refresh token survived the reset", name)
		}
	}
	if n := e.last(t, authtest.KindNotice); n.To != testMail || n.Token != string(auth.NoticePasswordChanged) {
		t.Errorf("owner not told: %+v", n)
	}
}

func TestResetTokenWorksOnlyOnce(t *testing.T) {
	e := newEnv(t)
	e.signUp(t, testMail, goodPW)
	_ = e.svc.RequestPasswordReset(ctx, testMail, ci)
	tok := e.last(t, authtest.KindReset).Token
	if err := e.svc.ConfirmPasswordReset(ctx, tok, newPW, ci); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.ConfirmPasswordReset(ctx, tok, "an attacker chosen passphrase", ci); !errors.Is(err, auth.ErrInvalidToken) {
		t.Fatalf("reset link reused: %v", err)
	}
	if _, err := e.svc.Login(ctx, testMail, newPW, ci); err != nil {
		t.Error("the second use changed the password")
	}
}

func TestResetTokenExpires(t *testing.T) {
	e := newEnv(t)
	e.signUp(t, testMail, goodPW)
	_ = e.svc.RequestPasswordReset(ctx, testMail, ci)
	tok := e.last(t, authtest.KindReset).Token
	e.clock.Advance(30*time.Minute + time.Second)
	if err := e.svc.ConfirmPasswordReset(ctx, tok, newPW, ci); !errors.Is(err, auth.ErrInvalidToken) {
		t.Fatalf("expired link accepted: %v", err)
	}
	if _, err := e.svc.Login(ctx, testMail, goodPW, ci); err != nil {
		t.Error("expired reset changed the password anyway")
	}
}

func TestWeakNewPasswordDoesNotBurnTheResetLink(t *testing.T) {
	e := newEnv(t)
	e.signUp(t, testMail, goodPW)
	_ = e.svc.RequestPasswordReset(ctx, testMail, ci)
	tok := e.last(t, authtest.KindReset).Token
	if err := e.svc.ConfirmPasswordReset(ctx, tok, "short", ci); !errors.Is(err, password.ErrTooShort) {
		t.Fatalf("got %v", err)
	}
	if err := e.svc.ConfirmPasswordReset(ctx, tok, newPW, ci); err != nil {
		t.Fatalf("link unusable after a typo: %v", err)
	}
}

func TestTokensOnlyWorkForTheirOwnPurpose(t *testing.T) {
	e := newEnv(t)
	_ = e.svc.Register(ctx, testMail, goodPW, ci)
	verify := e.last(t, authtest.KindVerify).Token
	e.signUp(t, "bob@example.com", goodPW)
	_ = e.svc.RequestPasswordReset(ctx, "bob@example.com", ci)
	reset := e.last(t, authtest.KindReset).Token

	if err := e.svc.ConfirmPasswordReset(ctx, verify, newPW, ci); !errors.Is(err, auth.ErrInvalidToken) {
		t.Errorf("verification link reset a password: %v", err)
	}
	if err := e.svc.VerifyEmail(ctx, reset, ci); !errors.Is(err, auth.ErrInvalidToken) {
		t.Errorf("reset link verified an email: %v", err)
	}
	if err := e.svc.ConfirmEmailChange(ctx, reset, ci); !errors.Is(err, auth.ErrInvalidToken) {
		t.Errorf("reset link changed an email: %v", err)
	}
	if err := e.svc.ConfirmEmailChange(ctx, verify, ci); !errors.Is(err, auth.ErrInvalidToken) {
		t.Errorf("verification link changed an email: %v", err)
	}
	if err := e.svc.ConfirmPasswordReset(ctx, "no-such-token", newPW, ci); !errors.Is(err, auth.ErrInvalidToken) {
		t.Errorf("unknown token: %v", err)
	}
}

func TestResetLinkDoesNothingForAnAccountLockedInTheMeantime(t *testing.T) {
	e := newEnv(t)
	id := e.signUp(t, testMail, goodPW)
	_ = e.svc.RequestPasswordReset(ctx, testMail, ci)
	_ = e.users.Modify(id, func(u *auth.User) { u.Status = auth.StatusLocked })
	if err := e.svc.ConfirmPasswordReset(ctx, e.last(t, authtest.KindReset).Token, newPW, ci); !errors.Is(err, auth.ErrInvalidToken) {
		t.Fatalf("got %v", err)
	}
	u, _ := e.users.ByID(ctx, id)
	if !e.hasher.Verify(goodPW, u.PasswordHash) {
		t.Error("password changed on a locked account")
	}
}

// ---- change password

func TestChangePasswordKeepsThisSessionAndEndsTheOthers(t *testing.T) {
	e := newEnv(t)
	id := e.signUp(t, testMail, goodPW)
	here, elsewhere := e.login(t), e.login(t)

	if err := e.svc.ChangePassword(ctx, id, here.SessionID, goodPW, newPW, ci); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Authenticate(ctx, here.AccessToken); err != nil {
		t.Errorf("the session that changed the password was ended: %v", err)
	}
	if _, err := e.svc.Authenticate(ctx, elsewhere.AccessToken); !errors.Is(err, auth.ErrInvalidToken) {
		t.Error("another session survived a password change")
	}
	if _, err := e.svc.Login(ctx, testMail, goodPW, ci); err != auth.ErrInvalidCredentials {
		t.Error("old password still works")
	}
	if _, err := e.svc.Login(ctx, testMail, newPW, ci); err != nil {
		t.Errorf("new password: %v", err)
	}
	if n := e.last(t, authtest.KindNotice); n.To != testMail || n.Token != string(auth.NoticePasswordChanged) {
		t.Errorf("owner not told: %+v", n)
	}
}

func TestChangePasswordNeedsTheOldPassword(t *testing.T) {
	e := newEnv(t)
	id := e.signUp(t, testMail, goodPW)
	other := e.login(t)

	if err := e.svc.ChangePassword(ctx, id, "", "not my password at all", newPW, ci); err != auth.ErrInvalidCredentials {
		t.Fatalf("got %v", err)
	}
	if _, err := e.svc.Login(ctx, testMail, goodPW, ci); err != nil {
		t.Error("a failed attempt changed the password")
	}
	if _, err := e.svc.Authenticate(ctx, other.AccessToken); err != nil {
		t.Error("a failed attempt ended sessions")
	}
	if len(e.mailer.Of(authtest.KindNotice)) != 0 {
		t.Error("a notice went out for a change that did not happen")
	}
}

func TestChangePasswordRejectsAWeakNewPasswordWithoutCountingAGuess(t *testing.T) {
	e := newEnv(t)
	id := e.signUp(t, testMail, goodPW)
	for i := 0; i < 8; i++ { // typos in the new password are not password guesses
		if err := e.svc.ChangePassword(ctx, id, "", goodPW, "short", ci); !errors.Is(err, password.ErrTooShort) {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if err := e.svc.ChangePassword(ctx, id, "", goodPW, newPW, ci); err != nil {
		t.Fatalf("locked out by typos: %v", err)
	}
}

func TestChangePasswordIsRateLimitedAgainstAThiefWithASession(t *testing.T) {
	e := newEnv(t)
	id := e.signUp(t, testMail, goodPW)
	for i := 0; i < 5; i++ {
		_ = e.svc.ChangePassword(ctx, id, "", "wrong wrong wrong wrong", newPW, ci)
	}
	if err := e.svc.ChangePassword(ctx, id, "", goodPW, newPW, ci); !errors.Is(err, auth.ErrRateLimited) {
		t.Fatalf("got %v", err)
	}
}

// ---- change email

func TestChangeEmailTakesEffectOnlyAfterTheNewAddressConfirms(t *testing.T) {
	e := newEnv(t)
	id := e.signUp(t, testMail, goodPW)

	if err := e.svc.RequestEmailChange(ctx, id, goodPW, " Alice2@Example.COM", ci); err != nil {
		t.Fatal(err)
	}
	m := e.last(t, authtest.KindEmailChange)
	if m.To != otherMail {
		t.Fatalf("link went to %q, not the new address", m.To)
	}
	if _, err := e.svc.Login(ctx, otherMail, goodPW, ci); err != auth.ErrInvalidCredentials {
		t.Error("new address works before it was confirmed")
	}
	if _, err := e.svc.Login(ctx, testMail, goodPW, ci); err != nil {
		t.Errorf("old address stopped working early: %v", err)
	}

	if err := e.svc.ConfirmEmailChange(ctx, m.Token, ci); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Login(ctx, otherMail, goodPW, ci); err != nil {
		t.Errorf("new address refused: %v", err)
	}
	if _, err := e.svc.Login(ctx, testMail, goodPW, ci); err != auth.ErrInvalidCredentials {
		t.Error("old address still works")
	}
	if n := e.last(t, authtest.KindNotice); n.To != testMail || n.Token != string(auth.NoticeEmailChanged) {
		t.Errorf("the OLD address was not told: %+v", n)
	}
	if err := e.svc.ConfirmEmailChange(ctx, m.Token, ci); !errors.Is(err, auth.ErrInvalidToken) {
		t.Errorf("link reused: %v", err)
	}
}

func TestChangeEmailNeedsThePasswordAndAValidAddress(t *testing.T) {
	e := newEnv(t)
	id := e.signUp(t, testMail, goodPW)
	if err := e.svc.RequestEmailChange(ctx, id, "wrong wrong wrong wrong", otherMail, ci); err != auth.ErrInvalidCredentials {
		t.Errorf("wrong password: %v", err)
	}
	if err := e.svc.RequestEmailChange(ctx, id, goodPW, "not an email", ci); !errors.Is(err, auth.ErrInvalidEmail) {
		t.Errorf("bad address: %v", err)
	}
	if err := e.svc.RequestEmailChange(ctx, id, goodPW, "ALICE@example.com", ci); err != nil {
		t.Errorf("same address: %v", err)
	}
	if n := len(e.mailer.Of(authtest.KindEmailChange)); n != 0 {
		t.Errorf("%d link emails for requests that should send none", n)
	}
}

func TestChangeEmailDoesNotRevealThatAnAddressIsTaken(t *testing.T) {
	e := newEnv(t)
	id := e.signUp(t, testMail, goodPW)
	e.signUp(t, "bob@example.com", goodPW)
	if err := e.svc.RequestEmailChange(ctx, id, goodPW, "bob@example.com", ci); err != nil {
		t.Fatalf("answer differs for a taken address: %v", err)
	}
	if len(e.mailer.Of(authtest.KindEmailChange)) != 0 {
		t.Error("a confirmation link was sent for an address that has an account")
	}
}

func TestChangeEmailFailsIfSomeoneTakesTheAddressFirst(t *testing.T) {
	e := newEnv(t)
	id := e.signUp(t, testMail, goodPW)
	_ = e.svc.RequestEmailChange(ctx, id, goodPW, "carol@example.com", ci)
	tok := e.last(t, authtest.KindEmailChange).Token
	e.signUp(t, "carol@example.com", goodPW) // registers while the link is in flight

	if err := e.svc.ConfirmEmailChange(ctx, tok, ci); !errors.Is(err, auth.ErrInvalidToken) {
		t.Fatalf("got %v", err)
	}
	if e.userID(t, testMail) != id {
		t.Error("account lost its address")
	}
}

func TestChangeEmailLinkExpires(t *testing.T) {
	e := newEnv(t)
	id := e.signUp(t, testMail, goodPW)
	_ = e.svc.RequestEmailChange(ctx, id, goodPW, otherMail, ci)
	e.clock.Advance(24*time.Hour + time.Second)
	if err := e.svc.ConfirmEmailChange(ctx, e.last(t, authtest.KindEmailChange).Token, ci); !errors.Is(err, auth.ErrInvalidToken) {
		t.Fatalf("got %v", err)
	}
}

// ---- delete account, logout everywhere, purge

func TestDeleteAccountIsSoftAndImmediate(t *testing.T) {
	e := newEnv(t)
	id := e.signUp(t, testMail, goodPW)
	a, b := e.login(t), e.login(t)

	if err := e.svc.DeleteAccount(ctx, id, "wrong wrong wrong wrong", ci); err != auth.ErrInvalidCredentials {
		t.Fatalf("wrong password: %v", err)
	}
	if u, _ := e.users.ByID(ctx, id); u.Status != auth.StatusActive {
		t.Fatal("a failed attempt deleted the account")
	}
	if err := e.svc.DeleteAccount(ctx, id, goodPW, ci); err != nil {
		t.Fatal(err)
	}

	u, err := e.users.ByID(ctx, id)
	if err != nil {
		t.Fatalf("row was removed at once, not soft-deleted: %v", err)
	}
	if u.Status != auth.StatusDeleted || u.DeletedAt == nil || strings.Contains(u.Email, "alice") {
		t.Errorf("deleted row: %+v", u)
	}
	for name, tk := range map[string]auth.Tokens{"a": a, "b": b} {
		if _, err := e.svc.Authenticate(ctx, tk.AccessToken); !errors.Is(err, auth.ErrInvalidToken) {
			t.Errorf("session %s survived deletion", name)
		}
	}
	if _, err := e.svc.Login(ctx, testMail, goodPW, ci); err != auth.ErrInvalidCredentials {
		t.Error("deleted account can log in")
	}
	if n := e.last(t, authtest.KindNotice); n.To != testMail || n.Token != string(auth.NoticeAccountDeleted) {
		t.Errorf("owner not told at the old address: %+v", n)
	}
	// The address is free again, and the new account is a different one.
	e.signUp(t, testMail, "brand new passphrase here")
	if e.userID(t, testMail) == id {
		t.Error("new registration reused the deleted account")
	}
}

func TestPurgeDeletedRemovesOnlyOldDeletedAccounts(t *testing.T) {
	e := newEnv(t)
	gone := e.signUp(t, "gone@example.com", goodPW)
	e.signUp(t, "stays@example.com", goodPW)
	_ = e.svc.DeleteAccount(ctx, gone, goodPW, ci)

	e.clock.Advance(29 * 24 * time.Hour)
	if n, err := e.svc.PurgeDeleted(ctx); err != nil || n != 0 {
		t.Fatalf("purged inside the retention period: %d %v", n, err)
	}
	e.clock.Advance(2 * 24 * time.Hour)
	n, err := e.svc.PurgeDeleted(ctx)
	if err != nil || n != 1 {
		t.Fatalf("got %d, %v", n, err)
	}
	if _, err := e.users.ByID(ctx, gone); !errors.Is(err, auth.ErrNotFound) {
		t.Error("deleted account still stored")
	}
	if e.users.Count() != 1 {
		t.Errorf("%d users left", e.users.Count())
	}
}

func TestPurgeDeletedNeedsAPurger(t *testing.T) {
	e := newEnv(t)
	svc, err := auth.New(auth.Deps{Users: e.users, Sessions: e.sessions, Refresh: e.refresh, Tokens: e.tokens, Mailer: e.mailer, Limiter: e.limiter, Hasher: e.hasher, Access: e.issuer}, auth.DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.PurgeDeleted(ctx); err == nil {
		t.Fatal("no error without a purger")
	}
}

func TestLogoutEverywhereEndsEverySession(t *testing.T) {
	e := newEnv(t)
	id := e.signUp(t, testMail, goodPW)
	e.signUp(t, "bob@example.com", goodPW)
	a, b := e.login(t), e.login(t)
	bob, _ := e.svc.Login(ctx, "bob@example.com", goodPW, ci)

	if err := e.svc.LogoutEverywhere(ctx, id, ci); err != nil {
		t.Fatal(err)
	}
	for _, tk := range []auth.Tokens{a, b} {
		if _, err := e.svc.Authenticate(ctx, tk.AccessToken); !errors.Is(err, auth.ErrInvalidToken) {
			t.Error("session survived")
		}
		if _, err := e.svc.Refresh(ctx, tk.RefreshToken, ci); !errors.Is(err, auth.ErrInvalidToken) {
			t.Error("refresh token survived")
		}
	}
	if _, err := e.svc.Authenticate(ctx, bob.AccessToken); err != nil {
		t.Error("another user was logged out")
	}
	if _, err := e.svc.Login(ctx, testMail, goodPW, ci); err != nil {
		t.Error("the account itself should still work")
	}
}

func TestLifecycleLogsNeverContainSecrets(t *testing.T) {
	e := newEnv(t)
	id := e.signUp(t, testMail, goodPW)
	_ = e.svc.RequestPasswordReset(ctx, testMail, ci)
	reset := e.last(t, authtest.KindReset).Token
	_ = e.svc.ConfirmPasswordReset(ctx, reset, newPW, ci)
	_ = e.svc.ChangePassword(ctx, id, "", newPW, "yet another long passphrase", ci)
	_ = e.svc.RequestEmailChange(ctx, id, "yet another long passphrase", otherMail, ci)
	change := e.last(t, authtest.KindEmailChange).Token
	_ = e.svc.ConfirmEmailChange(ctx, change, ci)
	_ = e.svc.ConfirmPasswordReset(ctx, reset, newPW, ci) // reuse, logs a warning
	_ = e.svc.DeleteAccount(ctx, id, "yet another long passphrase", ci)

	logs := e.logs.String()
	for name, secret := range map[string]string{
		"reset token": reset, "email change token": change, "old password": goodPW, "second password": newPW,
		"third password": "yet another long passphrase", "email": testMail, "new email": otherMail,
	} {
		if strings.Contains(logs, secret) {
			t.Errorf("logs contain the %s", name)
		}
	}
	if !strings.Contains(logs, `"event":"reset_done"`) || !strings.Contains(logs, `"event":"account_deleted"`) {
		t.Error("lifecycle events are not logged")
	}
}
