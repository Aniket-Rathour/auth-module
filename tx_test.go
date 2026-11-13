package auth_test

import (
	"context"
	"errors"
	"testing"
	"time"

	auth "github.com/Aniket-Rathour/auth-module"
	"github.com/Aniket-Rathour/auth-module/authtest"
)

// Failure injection: wrappers over the fakes that fail one operation on demand.
type flakySessions struct {
	*authtest.Sessions
	revokeUser, create error
}

func (f flakySessions) RevokeUser(c context.Context, u, ex string, at time.Time) error {
	if f.revokeUser != nil {
		return f.revokeUser
	}
	return f.Sessions.RevokeUser(c, u, ex, at)
}

func (f flakySessions) Create(c context.Context, s auth.Session) error {
	if f.create != nil {
		return f.create
	}
	return f.Sessions.Create(c, s)
}

type flakyRefresh struct {
	*authtest.Refresh
	insert error
}

func (f flakyRefresh) Insert(c context.Context, t auth.RefreshToken) error {
	if f.insert != nil {
		return f.insert
	}
	return f.Refresh.Insert(c, t)
}

type flakyTokens struct {
	*authtest.Tokens
	put error
}

func (f flakyTokens) Put(c context.Context, t auth.OneTimeToken) error {
	if f.put != nil {
		return f.put
	}
	return f.Tokens.Put(c, t)
}

type txEnv struct {
	*env
	tx *authtest.Tx
	fs *flakySessions
	fr *flakyRefresh
	ft *flakyTokens
}

func newTxEnv(t *testing.T) *txEnv {
	t.Helper()
	e := newEnv(t)
	x := &txEnv{env: e, tx: &authtest.Tx{}}
	x.fs, x.fr, x.ft = &flakySessions{Sessions: e.sessions}, &flakyRefresh{Refresh: e.refresh}, &flakyTokens{Tokens: e.tokens}
	svc, err := auth.New(auth.Deps{Users: e.users, Sessions: x.fs, Refresh: x.fr, Tokens: x.ft, Mailer: e.mailer,
		Limiter: e.limiter, Hasher: e.hasher, Access: e.issuer}, auth.DefaultConfig(), auth.WithClock(e.clock), auth.WithTransactor(x.tx))
	if err != nil {
		t.Fatal(err)
	}
	e.svc = svc
	return x
}

func (x *txEnv) last() error {
	r := x.tx.Results()
	if len(r) == 0 {
		return errors.New("no atomic unit ran")
	}
	return r[len(r)-1]
}

var errBoom = errors.New("database exploded")

func TestEveryMultiStepFlowRunsAsOneAtomicUnit(t *testing.T) {
	x := newTxEnv(t)
	steps := map[string]func() error{
		"register": func() error { return x.svc.Register(ctx, testMail, goodPW, ci) },
		"verify":   func() error { return x.svc.VerifyEmail(ctx, x.mailer.Of(authtest.KindVerify)[0].Token, ci) },
		"login":    func() error { _, err := x.svc.Login(ctx, testMail, goodPW, ci); return err },
		"password change": func() error {
			return x.svc.ChangePassword(ctx, x.userID(t, testMail), "", goodPW, newPW, ci)
		},
		"reset": func() error {
			_ = x.svc.RequestPasswordReset(ctx, testMail, ci)
			return x.svc.ConfirmPasswordReset(ctx, x.last2(t, authtest.KindReset), "yet another long passphrase", ci)
		},
		"email change": func() error {
			id := x.userID(t, testMail)
			_ = x.svc.RequestEmailChange(ctx, id, "yet another long passphrase", otherMail, ci)
			return x.svc.ConfirmEmailChange(ctx, x.last2(t, authtest.KindEmailChange), ci)
		},
		"delete": func() error {
			return x.svc.DeleteAccount(ctx, x.userID(t, otherMail), "yet another long passphrase", ci)
		},
	}
	for _, name := range []string{"register", "verify", "login", "password change", "reset", "email change", "delete"} {
		before := len(x.tx.Results())
		if err := steps[name](); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if n := len(x.tx.Results()) - before; n < 1 {
			t.Errorf("%s ran outside any atomic unit", name)
		}
		if err := x.last(); err != nil {
			t.Errorf("%s: last unit rolled back: %v", name, err)
		}
	}
}

func (x *txEnv) last2(t *testing.T, kind string) string {
	t.Helper()
	m := x.mailer.Of(kind)
	return m[len(m)-1].Token
}

func TestRefreshCommitsExpectedFailuresButRollsBackInfrastructureErrors(t *testing.T) {
	x := newTxEnv(t)
	x.signUp(t, testMail, goodPW)
	tk := x.login(t)

	// Reuse is an expected failure: the revocation must be KEPT, so the unit commits.
	next, err := x.svc.Refresh(ctx, tk.RefreshToken, ci)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x.svc.Refresh(ctx, tk.RefreshToken, ci); !errors.Is(err, auth.ErrTokenReuse) {
		t.Fatal(err)
	}
	if err := x.last(); err != nil {
		t.Errorf("reuse detection was rolled back (%v): the thief's session would stay alive", err)
	}

	// A database failure while storing the successor rolls everything back.
	x2 := newTxEnv(t)
	x2.signUp(t, testMail, goodPW)
	tk2 := x2.login(t)
	x2.fr.insert = errBoom
	if _, err := x2.svc.Refresh(ctx, tk2.RefreshToken, ci); !errors.Is(err, errBoom) {
		t.Fatalf("got %v", err)
	}
	if err := x2.last(); !errors.Is(err, errBoom) {
		t.Errorf("infrastructure failure was committed: %v", err)
	}
	_ = next
}

func TestPasswordResetIsAllOrNothing(t *testing.T) {
	x := newTxEnv(t)
	x.signUp(t, testMail, goodPW)
	_ = x.svc.RequestPasswordReset(ctx, testMail, ci)
	tok := x.last2(t, authtest.KindReset)

	x.fs.revokeUser = errBoom // the sessions cannot be ended, so the password must not change either
	err := x.svc.ConfirmPasswordReset(ctx, tok, newPW, ci)
	if !errors.Is(err, errBoom) {
		t.Fatalf("got %v", err)
	}
	if got := x.last(); !errors.Is(got, errBoom) {
		t.Errorf("a half-done reset was committed: %v", got)
	}
	if n := len(x.mailer.Of(authtest.KindNotice)); n != 0 {
		t.Errorf("a notice went out for a reset that failed")
	}
}

func TestChangePasswordAndDeleteRollBackWhenSessionsCannotBeEnded(t *testing.T) {
	x := newTxEnv(t)
	id := x.signUp(t, testMail, goodPW)
	x.fs.revokeUser = errBoom
	if err := x.svc.ChangePassword(ctx, id, "", goodPW, newPW, ci); !errors.Is(err, errBoom) {
		t.Fatalf("change: %v", err)
	}
	if err := x.last(); !errors.Is(err, errBoom) {
		t.Errorf("change committed: %v", err)
	}

	y := newTxEnv(t) // the fakes cannot undo the first write, so delete gets its own account
	id = y.signUp(t, testMail, goodPW)
	y.fs.revokeUser = errBoom
	if err := y.svc.DeleteAccount(ctx, id, goodPW, ci); !errors.Is(err, errBoom) {
		t.Fatalf("delete: %v", err)
	}
	if err := y.last(); !errors.Is(err, errBoom) {
		t.Errorf("delete committed: %v", err)
	}
}

func TestRegisterIsAtomicWithItsVerificationToken(t *testing.T) {
	x := newTxEnv(t)
	x.ft.put = errBoom
	err := x.svc.Register(ctx, testMail, goodPW, ci)
	if !errors.Is(err, errBoom) {
		t.Fatalf("got %v", err)
	}
	if got := x.last(); !errors.Is(got, errBoom) {
		t.Errorf("account committed without its token: %v", got)
	}
	if len(x.mailer.Sent()) != 0 {
		t.Error("an email went out although registration failed")
	}
}

func TestLoginCreatesSessionAndRefreshTokenTogether(t *testing.T) {
	x := newTxEnv(t)
	x.signUp(t, testMail, goodPW)
	x.fr.insert = errBoom
	if _, err := x.svc.Login(ctx, testMail, goodPW, ci); !errors.Is(err, errBoom) {
		t.Fatalf("got %v", err)
	}
	if err := x.last(); !errors.Is(err, errBoom) {
		t.Errorf("a session without a refresh token was committed: %v", err)
	}
}
