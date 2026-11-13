package auth_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	auth "github.com/Aniket-Rathour/auth-module"
	"github.com/Aniket-Rathour/auth-module/password"
)

func TestRegisterCreatesUnverifiedAccountAndQueuesEmail(t *testing.T) {
	e := newEnv(t)
	if err := e.svc.Register(ctx, "  Alice@Example.COM ", goodPW, ci); err != nil {
		t.Fatal(err)
	}
	u, err := e.users.ByEmail(ctx, testMail)
	if err != nil {
		t.Fatalf("user not stored under the normalized email: %v", err)
	}
	if u.Status != auth.StatusUnverified {
		t.Errorf("status %q", u.Status)
	}
	if strings.Contains(u.PasswordHash, goodPW) || !strings.HasPrefix(u.PasswordHash, "fake$v1$") {
		t.Errorf("password not hashed: %q", u.PasswordHash)
	}
	sent := e.mailer.Sent()
	if len(sent) != 1 || sent[0].To != testMail || len(sent[0].Token) != 43 {
		t.Fatalf("mail: %+v", sent)
	}
}

func TestRegisterExistingEmailLooksIdenticalToNewEmail(t *testing.T) {
	e := newEnv(t)
	first := e.svc.Register(ctx, testMail, goodPW, ci)
	second := e.svc.Register(ctx, "ALICE@example.com", "another long passphrase", ci)
	if first != nil || second != nil {
		t.Fatalf("answers differ: %v / %v", first, second)
	}
	if e.users.Count() != 1 {
		t.Errorf("duplicate created a second account")
	}
	if n := len(e.mailer.Sent()); n != 1 {
		t.Errorf("duplicate triggered %d emails in total", n-1)
	}
	if n := e.hasher.Hashes.Load(); n != 2 {
		t.Errorf("hashed %d times; the duplicate path must pay the same cost as a new account", n)
	}
	// The original owner's password is untouched by the second attempt.
	u, _ := e.users.ByEmail(ctx, testMail)
	if !e.hasher.Verify(goodPW, u.PasswordHash) {
		t.Error("second registration overwrote the first account's password")
	}
}

func TestRegisterRejectsBadInput(t *testing.T) {
	e := newEnv(t)
	if err := e.svc.Register(ctx, "not-an-email", goodPW, ci); !errors.Is(err, auth.ErrInvalidEmail) {
		t.Errorf("email: %v", err)
	}
	if err := e.svc.Register(ctx, testMail, "short", ci); !errors.Is(err, password.ErrTooShort) {
		t.Errorf("short password: %v", err)
	}
	if err := e.svc.Register(ctx, testMail, strings.Repeat("a", 129), ci); !errors.Is(err, password.ErrPolicyTooLong) {
		t.Errorf("long password: %v", err)
	}
	if e.users.Count() != 0 || len(e.mailer.Sent()) != 0 {
		t.Error("rejected input left traces")
	}
}

func TestRegisterSurvivesMailFailureWithoutRevealingIt(t *testing.T) {
	e := newEnv(t)
	e.mailer.Err = errors.New("smtp down")
	if err := e.svc.Register(ctx, testMail, goodPW, ci); err != nil {
		t.Fatalf("mail failure leaked to the caller: %v", err)
	}
	if e.users.Count() != 1 {
		t.Error("account should exist so the user can ask for a new link")
	}
	if !strings.Contains(e.logs.String(), "register_mail_failed") {
		t.Error("mail failure was not logged")
	}
}

func TestVerifyEmailActivatesAccountOnce(t *testing.T) {
	e := newEnv(t)
	_ = e.svc.Register(ctx, testMail, goodPW, ci)
	tok := e.mailer.Sent()[0].Token

	if err := e.svc.VerifyEmail(ctx, tok, ci); err != nil {
		t.Fatal(err)
	}
	u, _ := e.users.ByEmail(ctx, testMail)
	if u.Status != auth.StatusActive {
		t.Errorf("status %q", u.Status)
	}
	if err := e.svc.VerifyEmail(ctx, tok, ci); !errors.Is(err, auth.ErrInvalidToken) {
		t.Errorf("verification link worked twice: %v", err)
	}
}

func TestVerifyEmailRejectsExpiredAndUnknownTokens(t *testing.T) {
	e := newEnv(t)
	_ = e.svc.Register(ctx, testMail, goodPW, ci)
	tok := e.mailer.Sent()[0].Token

	if err := e.svc.VerifyEmail(ctx, "no-such-token", ci); !errors.Is(err, auth.ErrInvalidToken) {
		t.Errorf("unknown: %v", err)
	}
	if err := e.svc.VerifyEmail(ctx, "", ci); !errors.Is(err, auth.ErrInvalidToken) {
		t.Errorf("empty: %v", err)
	}
	e.clock.Advance(24*time.Hour + time.Second)
	if err := e.svc.VerifyEmail(ctx, tok, ci); !errors.Is(err, auth.ErrInvalidToken) {
		t.Errorf("expired: %v", err)
	}
	u, _ := e.users.ByEmail(ctx, testMail)
	if u.Status != auth.StatusUnverified {
		t.Error("expired link activated the account")
	}
}

func TestVerifyEmailNeverReactivatesALockedAccount(t *testing.T) {
	e := newEnv(t)
	_ = e.svc.Register(ctx, testMail, goodPW, ci)
	u, _ := e.users.ByEmail(ctx, testMail)
	_ = e.users.Modify(u.ID, func(u *auth.User) { u.Status = auth.StatusLocked })
	if err := e.svc.VerifyEmail(ctx, e.mailer.Sent()[0].Token, ci); err != nil {
		t.Fatal(err)
	}
	u, _ = e.users.ByEmail(ctx, testMail)
	if u.Status != auth.StatusLocked {
		t.Errorf("status became %q", u.Status)
	}
}
