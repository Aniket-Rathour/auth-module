package postgres_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	auth "github.com/Aniket-Rathour/auth-module"
	"github.com/Aniket-Rathour/auth-module/authtest"
	"github.com/Aniket-Rathour/auth-module/authtest/storetest"
	"github.com/Aniket-Rathour/auth-module/password"
	"github.com/Aniket-Rathour/auth-module/postgres"
	"github.com/Aniket-Rathour/auth-module/ratelimit"
	"github.com/Aniket-Rathour/auth-module/token"
)

var ctx = context.Background()

// testDB creates a throwaway database, migrates it, and drops it when the test ends.
// Set AUTH_TEST_POSTGRES_URL to a superuser-ish URL, for example
// postgres://auth:authdev@127.0.0.1:55432/auth?sslmode=disable (see make db-up).
func testDB(t *testing.T) (url string, pool *pgxpool.Pool) {
	t.Helper()
	admin := os.Getenv("AUTH_TEST_POSTGRES_URL")
	if admin == "" {
		t.Skip("AUTH_TEST_POSTGRES_URL is not set; run `make db-up` and see docs/deploy.md")
	}
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	name := "authtest_" + hex.EncodeToString(b)

	conn, err := pgx.Connect(ctx, admin)
	if err != nil {
		t.Fatalf("cannot reach Postgres: %v", err)
	}
	if _, err := conn.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	u, _ := neturl(admin, name)
	t.Cleanup(func() {
		_, _ = conn.Exec(ctx, "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
		_ = conn.Close(ctx)
	})
	if err := postgres.Migrate(u); err != nil {
		t.Fatal(err)
	}
	pool, err = pgxpool.New(ctx, u)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return u, pool
}

func neturl(admin, db string) (string, error) {
	p, err := url.Parse(admin)
	if err != nil {
		return "", err
	}
	p.Path = "/" + db
	return p.String(), nil
}

func newStores(t *testing.T) (*postgres.Stores, *pgxpool.Pool, string) {
	url, pool := testDB(t)
	return postgres.New(pool), pool, url
}

func TestStoresMeetTheStoreContract(t *testing.T) {
	st, pool, _ := newStores(t)
	storetest.Run(t, func(t *testing.T) storetest.Stores {
		if _, err := pool.Exec(ctx, `TRUNCATE users, roles CASCADE`); err != nil {
			t.Fatal(err)
		}
		return storetest.Stores{Users: st.Users, Sessions: st.Sessions, Refresh: st.Refresh, Tokens: st.Tokens, Purger: st.Users, CascadesOnPurge: true}
	})
}

func TestMigrationsGoUpDownAndUpAgain(t *testing.T) {
	url, pool := testDB(t)
	count := func() int {
		var n int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public' AND table_name IN ('users','sessions','refresh_tokens','one_time_tokens','audit_events','roles','user_roles')`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if v, dirty, err := postgres.Version(url); err != nil || v != 1 || dirty {
		t.Fatalf("version %d dirty=%v err=%v", v, dirty, err)
	}
	if n := count(); n != 7 {
		t.Fatalf("%d tables after up", n)
	}
	if err := postgres.Migrate(url); err != nil {
		t.Fatalf("running Migrate on a current schema must be a no-op: %v", err)
	}
	if err := postgres.MigrateDown(url, 1); err != nil {
		t.Fatal(err)
	}
	if n := count(); n != 0 {
		t.Fatalf("%d tables left after down", n)
	}
	if err := postgres.Migrate(url); err != nil {
		t.Fatal(err)
	}
	if n := count(); n != 7 {
		t.Fatalf("%d tables after the second up", n)
	}
}

func TestSchemaRefusesBadRowsEvenFromRawSQL(t *testing.T) {
	_, pool, _ := newStores(t)
	ok := `INSERT INTO users (id, email, password_hash, status, created_at) VALUES ('u1','a@example.com','h','active', now())`
	if _, err := pool.Exec(ctx, ok); err != nil {
		t.Fatal(err)
	}
	bad := map[string]string{
		"upper-case email":                  `INSERT INTO users (id, email, password_hash, status, created_at) VALUES ('u2','Bob@Example.com','h','active', now())`,
		"email with spaces around":          `INSERT INTO users (id, email, password_hash, status, created_at) VALUES ('u3',' bob@example.com','h','active', now())`,
		"too short email":                   `INSERT INTO users (id, email, password_hash, status, created_at) VALUES ('u4','a@','h','active', now())`,
		"duplicate email":                   `INSERT INTO users (id, email, password_hash, status, created_at) VALUES ('u5','a@example.com','h','active', now())`,
		"unknown status":                    `INSERT INTO users (id, email, password_hash, status, created_at) VALUES ('u6','c@example.com','h','superuser', now())`,
		"deleted without a time":            `INSERT INTO users (id, email, password_hash, status, created_at) VALUES ('u7','d@example.com','h','deleted', now())`,
		"time on a live account":            `INSERT INTO users (id, email, password_hash, status, created_at, deleted_at) VALUES ('u8','e@example.com','h','active', now(), now())`,
		"bad role name":                     `INSERT INTO roles (name) VALUES ('Admin!')`,
		"role for a ghost user":             `INSERT INTO user_roles (user_id, role) VALUES ('ghost','x')`,
		"session for a ghost user":          `INSERT INTO sessions (id, user_id, family_id, created_at, expires_at) VALUES ('s1','ghost','f', now(), now() + interval '1 hour')`,
		"session ending before it began":    `INSERT INTO sessions (id, user_id, family_id, created_at, expires_at) VALUES ('s2','u1','f', now(), now() - interval '1 hour')`,
		"refresh token for a ghost session": `INSERT INTO refresh_tokens (hash, session_id, family_id, user_id, created_at, expires_at) VALUES ('h','ghost','f','u1', now(), now())`,
		"unknown token purpose":             `INSERT INTO one_time_tokens (hash, purpose, user_id, expires_at) VALUES ('t','launch_missiles','u1', now())`,
	}
	for name, q := range bad {
		if _, err := pool.Exec(ctx, q); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestRolesAreStoredAndCascade(t *testing.T) {
	st, _, _ := newStores(t)
	u := auth.User{ID: "u1", Email: "a@example.com", PasswordHash: "h", Status: auth.StatusActive, CreatedAt: time.Now().UTC()}
	if err := st.Users.Create(ctx, u); err != nil {
		t.Fatal(err)
	}
	for _, r := range []string{"editor", "admin", "editor"} { // granting twice is fine
		if err := st.Users.GrantRole(ctx, "u1", r); err != nil {
			t.Fatalf("grant %s: %v", r, err)
		}
	}
	got, _ := st.Users.ByID(ctx, "u1")
	if len(got.Roles) != 2 || got.Roles[0] != "admin" || got.Roles[1] != "editor" {
		t.Fatalf("roles %v", got.Roles)
	}
	if err := st.Users.GrantRole(ctx, "ghost", "editor"); !errors.Is(err, auth.ErrNotFound) {
		t.Errorf("grant to a missing user: %v", err)
	}
	if err := st.Users.GrantRole(ctx, "u1", "Not A Valid Role"); err == nil {
		t.Error("invalid role name accepted")
	}
	if err := st.Users.RevokeRole(ctx, "u1", "admin"); err != nil {
		t.Fatal(err)
	}
	if err := st.Users.RevokeRole(ctx, "u1", "never-had"); err != nil {
		t.Errorf("revoking a role the user lacks: %v", err)
	}
	got, _ = st.Users.ByEmail(ctx, "a@example.com")
	if len(got.Roles) != 1 || got.Roles[0] != "editor" {
		t.Fatalf("roles after revoke %v", got.Roles)
	}
}

func TestAuditTrailIsAppendOnlyAndOutlivesAccounts(t *testing.T) {
	st, pool, _ := newStores(t)
	base := time.Now().UTC().Truncate(time.Microsecond)
	for i, typ := range []auth.EventType{auth.EventLoginFailed, auth.EventLoginOK, auth.EventRefreshReuse} {
		err := st.Audit.Record(ctx, auth.Event{Time: base.Add(time.Duration(i) * time.Second), Type: typ, UserID: "u1", IP: "203.0.113.9", UserAgent: "ua", Reason: "r"})
		if err != nil {
			t.Fatal(err)
		}
	}
	_ = st.Audit.Record(ctx, auth.Event{Time: base, Type: auth.EventLogout, UserID: "u2"})

	evs, err := st.Audit.ByUser(ctx, "u1", 10)
	if err != nil || len(evs) != 3 {
		t.Fatalf("%d events, %v", len(evs), err)
	}
	if evs[0].Type != auth.EventRefreshReuse || evs[2].Type != auth.EventLoginFailed || evs[0].IP != "203.0.113.9" || evs[0].UserAgent != "ua" || evs[0].Time.Location() != time.UTC {
		t.Errorf("order or fields: %+v", evs)
	}
	if !evs[0].Time.Equal(base.Add(2 * time.Second)) {
		t.Errorf("time %s", evs[0].Time)
	}
	if all, _ := st.Audit.Recent(ctx, 2); len(all) != 2 {
		t.Errorf("limit not applied: %d", len(all))
	}

	_, err = pool.Exec(ctx, `UPDATE audit_events SET type = 'login_ok'`)
	if err == nil || !strings.Contains(err.Error(), "cannot be changed") {
		t.Fatalf("audit rows can be edited: %v", err)
	}
	n, err := st.Audit.DeleteBefore(ctx, base.Add(time.Millisecond))
	if err != nil || n != 2 { // the two events at exactly base (u1's first and u2's)
		t.Fatalf("deleted %d, %v", n, err)
	}
}

func TestTransactionsCommitRollbackAndNest(t *testing.T) {
	st, _, _ := newStores(t)
	mk := func(id, email string) auth.User {
		return auth.User{ID: id, Email: email, PasswordHash: "h", Status: auth.StatusActive, CreatedAt: time.Now().UTC()}
	}
	errBoom := errors.New("errBoom")

	if err := st.Tx.InTx(ctx, func(ctx context.Context) error { return st.Users.Create(ctx, mk("c1", "commit@example.com")) }); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Users.ByID(ctx, "c1"); err != nil {
		t.Errorf("commit lost: %v", err)
	}

	err := st.Tx.InTx(ctx, func(ctx context.Context) error {
		if err := st.Users.Create(ctx, mk("r1", "rollback@example.com")); err != nil {
			return err
		}
		return errBoom
	})
	if !errors.Is(err, errBoom) {
		t.Fatalf("got %v", err)
	}
	if _, err := st.Users.ByID(ctx, "r1"); !errors.Is(err, auth.ErrNotFound) {
		t.Errorf("rolled-back row exists: %v", err)
	}

	// Inside a transaction a duplicate email is still ErrEmailTaken, and the whole unit rolls back.
	err = st.Tx.InTx(ctx, func(ctx context.Context) error {
		if err := st.Users.Create(ctx, mk("n1", "nested@example.com")); err != nil {
			return err
		}
		return st.Users.Create(ctx, mk("n2", "commit@example.com"))
	})
	if !errors.Is(err, auth.ErrEmailTaken) {
		t.Fatalf("got %v", err)
	}
	if _, err := st.Users.ByID(ctx, "n1"); !errors.Is(err, auth.ErrNotFound) {
		t.Error("the first half of a failed unit survived")
	}

	// A nested InTx joins the outer one: an error in the inner rolls back both.
	_ = st.Tx.InTx(ctx, func(ctx context.Context) error {
		_ = st.Tx.InTx(ctx, func(ctx context.Context) error { return st.Users.Create(ctx, mk("j1", "joined@example.com")) })
		return errBoom
	})
	if _, err := st.Users.ByID(ctx, "j1"); !errors.Is(err, auth.ErrNotFound) {
		t.Error("an inner unit committed on its own")
	}

	// A panic rolls back and is re-raised.
	func() {
		defer func() { _ = recover() }()
		_ = st.Tx.InTx(ctx, func(ctx context.Context) error {
			_ = st.Users.Create(ctx, mk("p1", "panic@example.com"))
			panic("oops")
		})
	}()
	if _, err := st.Users.ByID(ctx, "p1"); !errors.Is(err, auth.ErrNotFound) {
		t.Error("a panicking unit committed")
	}
}

func TestCleanupRemovesOnlyOldRows(t *testing.T) {
	st, pool, _ := newStores(t)
	now := time.Now().UTC().Truncate(time.Microsecond)
	u := auth.User{ID: "u1", Email: "a@example.com", PasswordHash: "h", Status: auth.StatusActive, CreatedAt: now}
	_ = st.Users.Create(ctx, u)
	sess := func(id string, created, expires time.Time) {
		if err := st.Sessions.Create(ctx, auth.Session{ID: id, UserID: "u1", FamilyID: id, CreatedAt: created, ExpiresAt: expires}); err != nil {
			t.Fatal(err)
		}
	}
	sess("expired-long-ago", now.Add(-72*time.Hour), now.Add(-48*time.Hour))
	sess("revoked-long-ago", now.Add(-72*time.Hour), now.Add(48*time.Hour))
	_ = st.Sessions.Revoke(ctx, "revoked-long-ago", now.Add(-50*time.Hour))
	sess("live", now.Add(-time.Hour), now.Add(time.Hour))
	sess("just-revoked", now.Add(-time.Hour), now.Add(time.Hour))
	_ = st.Sessions.Revoke(ctx, "just-revoked", now.Add(-time.Minute))
	_ = st.Refresh.Insert(ctx, auth.RefreshToken{Hash: "rt1", SessionID: "expired-long-ago", FamilyID: "f", UserID: "u1", CreatedAt: now.Add(-72 * time.Hour), ExpiresAt: now.Add(-48 * time.Hour)})
	_ = st.Tokens.Put(ctx, auth.OneTimeToken{Hash: "old", Purpose: auth.PurposeVerifyEmail, UserID: "u1", ExpiresAt: now.Add(-48 * time.Hour)})
	_ = st.Tokens.Put(ctx, auth.OneTimeToken{Hash: "fresh", Purpose: auth.PurposeVerifyEmail, UserID: "u1", ExpiresAt: now.Add(time.Hour)})

	c, err := st.Cleanup(ctx, now.Add(-24*time.Hour))
	if err != nil || c.Sessions != 2 || c.OneTimeTokens != 1 {
		t.Fatalf("%+v, %v", c, err)
	}
	var n int
	_ = pool.QueryRow(ctx, `SELECT count(*) FROM refresh_tokens`).Scan(&n)
	if n != 0 {
		t.Error("the refresh token of a removed session survived")
	}
	for _, id := range []string{"live", "just-revoked"} {
		if _, err := st.Sessions.ByID(ctx, id); err != nil {
			t.Errorf("%s was removed: %v", id, err)
		}
	}
	if _, err := st.Tokens.Consume(ctx, auth.PurposeVerifyEmail, "fresh", now); err != nil {
		t.Errorf("fresh token removed: %v", err)
	}
}

// ---- the Service on a real database

type rig struct {
	*postgres.Stores
	pool  *pgxpool.Pool
	svc   *auth.Service
	clock *authtest.Clock
	mail  *authtest.Mailer
	sess  *flakySessions
	ref   *flakyRefresh
}

type flakySessions struct {
	*postgres.Sessions
	revokeUser error
}

func (f *flakySessions) RevokeUser(c context.Context, u, ex string, at time.Time) error {
	if f.revokeUser != nil {
		return f.revokeUser
	}
	return f.Sessions.RevokeUser(c, u, ex, at)
}

type flakyRefresh struct {
	*postgres.RefreshTokens
	insert error
}

func (f *flakyRefresh) Insert(c context.Context, t auth.RefreshToken) error {
	if f.insert != nil {
		return f.insert
	}
	return f.RefreshTokens.Insert(c, t)
}

const (
	pw    = "correct horse battery staple"
	email = "alice@example.com"
)

var client = auth.ClientInfo{IP: "203.0.113.9", UserAgent: "test/1.0"}

func newRig(t *testing.T) *rig {
	t.Helper()
	st, pool, _ := newStores(t)
	hasher, err := password.New(password.Floor)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := token.GenerateKey("k1")
	iss, err := token.NewIssuer(token.Config{Issuer: "i", Audience: "a", Lifetime: 10 * time.Minute, Leeway: 30 * time.Second, Signing: key})
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{Stores: st, pool: pool, clock: authtest.NewClock(time.Now().UTC().Truncate(time.Microsecond)), mail: authtest.NewMailer()}
	r.sess, r.ref = &flakySessions{Sessions: st.Sessions}, &flakyRefresh{RefreshTokens: st.Refresh}
	lim, _ := ratelimit.New(ratelimit.DefaultConfig(), r.clock)
	r.svc, err = auth.New(auth.Deps{Users: st.Users, Sessions: r.sess, Refresh: r.ref, Tokens: st.Tokens, Mailer: r.mail, Limiter: lim, Hasher: hasher, Access: iss},
		auth.DefaultConfig(), auth.WithClock(r.clock), auth.WithTransactor(st.Tx), auth.WithPurger(st.Users), auth.WithAuditor(st.Audit))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *rig) signUp(t *testing.T, addr string) string {
	t.Helper()
	if err := r.svc.Register(ctx, addr, pw, client); err != nil {
		t.Fatal(err)
	}
	m := r.mail.Of(authtest.KindVerify)
	if err := r.svc.VerifyEmail(ctx, m[len(m)-1].Token, client); err != nil {
		t.Fatal(err)
	}
	u, err := r.Users.ByEmail(ctx, addr)
	if err != nil {
		t.Fatal(err)
	}
	return u.ID
}

func (r *rig) liveSessions(t *testing.T, userID string) int {
	t.Helper()
	var n int
	if err := r.pool.QueryRow(ctx, `SELECT count(*) FROM sessions WHERE user_id = $1 AND revoked_at IS NULL`, userID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestWholeLifecycleOnRealPostgres(t *testing.T) {
	r := newRig(t)
	id := r.signUp(t, email)

	tk, err := r.svc.Login(ctx, email, pw, client)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := r.svc.Authenticate(ctx, tk.AccessToken); err != nil || p.UserID != id {
		t.Fatalf("%+v %v", p, err)
	}
	next, err := r.svc.Refresh(ctx, tk.RefreshToken, client)
	if err != nil {
		t.Fatal(err)
	}
	// Reuse: the revocation must survive (committed), not be rolled back with the failed request.
	if _, err := r.svc.Refresh(ctx, tk.RefreshToken, client); !errors.Is(err, auth.ErrTokenReuse) {
		t.Fatal(err)
	}
	if _, err := r.svc.Authenticate(ctx, next.AccessToken); !errors.Is(err, auth.ErrInvalidToken) {
		t.Error("reuse detection did not end the session in the database")
	}
	if n := r.liveSessions(t, id); n != 0 {
		t.Errorf("%d live sessions after reuse", n)
	}

	// Password reset ends every session, atomically.
	a, b := mustLogin(t, r), mustLogin(t, r)
	_ = r.svc.RequestPasswordReset(ctx, email, client)
	rs := r.mail.Of(authtest.KindReset)
	if err := r.svc.ConfirmPasswordReset(ctx, rs[len(rs)-1].Token, "a brand new passphrase!", client); err != nil {
		t.Fatal(err)
	}
	for _, x := range []auth.Tokens{a, b} {
		if _, err := r.svc.Authenticate(ctx, x.AccessToken); !errors.Is(err, auth.ErrInvalidToken) {
			t.Error("a session survived the reset")
		}
	}
	if _, err := r.svc.Login(ctx, email, "a brand new passphrase!", client); err != nil {
		t.Fatalf("new password: %v", err)
	}

	// Change email, then delete, then purge.
	if err := r.svc.RequestEmailChange(ctx, id, "a brand new passphrase!", "alice2@example.com", client); err != nil {
		t.Fatal(err)
	}
	ec := r.mail.Of(authtest.KindEmailChange)
	if err := r.svc.ConfirmEmailChange(ctx, ec[len(ec)-1].Token, client); err != nil {
		t.Fatal(err)
	}
	if err := r.svc.DeleteAccount(ctx, id, "a brand new passphrase!", client); err != nil {
		t.Fatal(err)
	}
	u, err := r.Users.ByID(ctx, id)
	if err != nil || u.Status != auth.StatusDeleted || u.DeletedAt == nil || strings.Contains(u.Email, "alice") {
		t.Fatalf("soft delete: %+v %v", u, err)
	}
	r.clock.Advance(31 * 24 * time.Hour)
	if n, err := r.svc.PurgeDeleted(ctx); err != nil || n != 1 {
		t.Fatalf("purged %d, %v", n, err)
	}
	if _, err := r.Users.ByID(ctx, id); !errors.Is(err, auth.ErrNotFound) {
		t.Error("purged user still there")
	}

	// The audit trail is in the database, and it outlived the account.
	evs, err := r.Audit.ByUser(ctx, id, 100)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[auth.EventType]bool{}
	for _, e := range evs {
		seen[e.Type] = true
	}
	for _, want := range []auth.EventType{auth.EventRegisterOK, auth.EventEmailVerified, auth.EventLoginOK, auth.EventRefreshReuse, auth.EventResetDone, auth.EventEmailChanged, auth.EventAccountDeleted} {
		if !seen[want] {
			t.Errorf("audit trail lacks %s", want)
		}
	}
}

func mustLogin(t *testing.T, r *rig) auth.Tokens {
	t.Helper()
	tk, err := r.svc.Login(ctx, email, pw, client)
	if err != nil {
		t.Fatal(err)
	}
	return tk
}

// The point of the transactor: a failure half way through leaves nothing behind.
func TestAFailedPasswordResetChangesNothingAndTheLinkStillWorks(t *testing.T) {
	r := newRig(t)
	id := r.signUp(t, email)
	tk := mustLogin(t, r)
	_ = r.svc.RequestPasswordReset(ctx, email, client)
	link := r.mail.Of(authtest.KindReset)[0].Token

	errBoom := errors.New("database hiccup")
	r.sess.revokeUser = errBoom
	if err := r.svc.ConfirmPasswordReset(ctx, link, "a brand new passphrase!", client); !errors.Is(err, errBoom) {
		t.Fatalf("got %v", err)
	}
	if _, err := r.svc.Login(ctx, email, pw, client); err != nil {
		t.Fatalf("the password changed although the reset failed: %v", err)
	}
	if _, err := r.svc.Authenticate(ctx, tk.AccessToken); err != nil {
		t.Errorf("a session was ended by a failed reset: %v", err)
	}
	if n := r.liveSessions(t, id); n != 2 {
		t.Errorf("%d live sessions", n)
	}

	r.sess.revokeUser = nil // the hiccup is over: the very same link works, because the failed attempt did not use it up
	if err := r.svc.ConfirmPasswordReset(ctx, link, "a brand new passphrase!", client); err != nil {
		t.Fatalf("the link was burned by the failed attempt: %v", err)
	}
	if _, err := r.svc.Authenticate(ctx, tk.AccessToken); !errors.Is(err, auth.ErrInvalidToken) {
		t.Error("the retry did not end the sessions")
	}
}

func TestAFailedRotationLeavesTheOldRefreshTokenUsable(t *testing.T) {
	r := newRig(t)
	r.signUp(t, email)
	tk := mustLogin(t, r)

	r.ref.insert = errors.New("disk full")
	if _, err := r.svc.Refresh(ctx, tk.RefreshToken, client); err == nil {
		t.Fatal("refresh succeeded without storing the new token")
	}
	r.ref.insert = nil
	if _, err := r.svc.Refresh(ctx, tk.RefreshToken, client); err != nil {
		t.Fatalf("the client is logged out by a server-side failure: %v", err)
	}
}

func TestConcurrentRefreshOnPostgresYieldsAtMostOneWinner(t *testing.T) {
	r := newRig(t)
	id := r.signUp(t, email)
	tk := mustLogin(t, r)
	const n = 16
	var ok, reuse, other atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			switch _, err := r.svc.Refresh(ctx, tk.RefreshToken, client); {
			case err == nil:
				ok.Add(1)
			case errors.Is(err, auth.ErrTokenReuse):
				reuse.Add(1)
			default:
				other.Add(1)
			}
		}()
	}
	wg.Wait()
	if ok.Load() > 1 || reuse.Load() < n-1 || other.Load() != 0 {
		t.Fatalf("ok=%d reuse=%d other=%d", ok.Load(), reuse.Load(), other.Load())
	}
	if live := r.liveSessions(t, id); live != 0 {
		t.Errorf("%d sessions survived a refresh race", live)
	}
}

func TestConcurrentRegistrationsOfOneAddressMakeOneAccount(t *testing.T) {
	r := newRig(t)
	var wg sync.WaitGroup
	var failed atomic.Int32
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := r.svc.Register(ctx, "race@example.com", pw, client); err != nil {
				failed.Add(1)
			}
		}()
	}
	wg.Wait()
	var users int
	_ = r.pool.QueryRow(ctx, `SELECT count(*) FROM users WHERE email = 'race@example.com'`).Scan(&users)
	if failed.Load() != 0 || users != 1 || len(r.mail.Of(authtest.KindVerify)) != 1 {
		t.Fatalf("errors=%d users=%d emails=%d: every caller must get the same answer and only one account and email may result",
			failed.Load(), users, len(r.mail.Of(authtest.KindVerify)))
	}
}
