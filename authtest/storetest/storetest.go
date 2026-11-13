// Package storetest is the contract that every implementation of the store ports must meet.
// The in-memory fakes in package authtest run it, and so does the Postgres adapter, so a
// green test with the fakes means the same thing as a green test with the real database.
//
//	storetest.Run(t, func(t *testing.T) storetest.Stores { return ...fresh, empty stores... })
//
// It checks the rules the core relies on: unique emails, ErrNotFound and ErrEmailTaken,
// atomic single-use tokens that exactly one of many concurrent callers can consume, idempotent
// revocation, and cleanup of deleted accounts.
package storetest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	auth "github.com/Aniket-Rathour/auth-module"
)

// Stores is one fresh, empty set of stores.
type Stores struct {
	Users    auth.UserStore
	Sessions auth.SessionStore
	Refresh  auth.RefreshStore
	Tokens   auth.TokenStore
	Purger   auth.AccountPurger
	// CascadesOnPurge is true when purging a user also removes their sessions and tokens (a database with foreign keys).
	CascadesOnPurge bool
}

var (
	ctx = context.Background()
	t0  = time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
)

func id() string { b := make([]byte, 16); _, _ = rand.Read(b); return hex.EncodeToString(b) }

// Run runs every contract test; each gets its own fresh Stores from newStores.
func Run(t *testing.T, newStores func(t *testing.T) Stores) {
	for name, f := range map[string]func(*testing.T, Stores){
		"users/create and fetch":                        usersCreateFetch,
		"users/duplicate email":                         usersDuplicate,
		"users/concurrent create has one winner":        usersConcurrentCreate,
		"users/not found":                               usersNotFound,
		"users/update changes only the given fields":    usersUpdate,
		"users/update to a taken email changes nothing": usersUpdateTaken,
		"users/update unknown user":                     usersUpdateUnknown,
		"users/purge deleted":                           usersPurge,
		"sessions/create and fetch":                     sessionsCreateFetch,
		"sessions/revoke is idempotent":                 sessionsRevoke,
		"sessions/revoke family":                        sessionsRevokeFamily,
		"sessions/revoke user except one":               sessionsRevokeUser,
		"refresh/consume once":                          refreshConsumeOnce,
		"refresh/concurrent consume has one winner":     refreshConcurrent,
		"tokens/round trip and purpose":                 tokensPurpose,
		"tokens/concurrent consume has one winner":      tokensConcurrent,
	} {
		t.Run(name, func(t *testing.T) { f(t, newStores(t)) })
	}
}

func mkUser(t *testing.T, s Stores, email string) auth.User {
	t.Helper()
	u := auth.User{ID: id(), Email: email, PasswordHash: "hash-" + email, Status: auth.StatusActive, CreatedAt: t0}
	if err := s.Users.Create(ctx, u); err != nil {
		t.Fatalf("create %s: %v", email, err)
	}
	return u
}

func mkSession(t *testing.T, s Stores, userID, family string) auth.Session {
	t.Helper()
	sess := auth.Session{ID: id(), UserID: userID, FamilyID: family, Device: "dev", IP: "203.0.113.9", UserAgent: "ua", CreatedAt: t0, ExpiresAt: t0.Add(time.Hour)}
	if err := s.Sessions.Create(ctx, sess); err != nil {
		t.Fatal(err)
	}
	return sess
}

func eq(t *testing.T, what string, got, want time.Time) {
	t.Helper()
	if !got.Equal(want) {
		t.Errorf("%s: %s, want %s", what, got, want)
	}
}

func usersCreateFetch(t *testing.T, s Stores) {
	u := mkUser(t, s, "alice@example.com")
	for name, get := range map[string]func() (auth.User, error){
		"ByEmail": func() (auth.User, error) { return s.Users.ByEmail(ctx, "alice@example.com") },
		"ByID":    func() (auth.User, error) { return s.Users.ByID(ctx, u.ID) },
	} {
		got, err := get()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got.ID != u.ID || got.Email != u.Email || got.PasswordHash != u.PasswordHash || got.Status != auth.StatusActive || got.MFAEnabled || len(got.Roles) != 0 || got.DeletedAt != nil {
			t.Errorf("%s: %+v", name, got)
		}
		eq(t, name+" CreatedAt", got.CreatedAt, t0)
	}
}

func usersDuplicate(t *testing.T, s Stores) {
	mkUser(t, s, "alice@example.com")
	err := s.Users.Create(ctx, auth.User{ID: id(), Email: "alice@example.com", PasswordHash: "x", Status: auth.StatusUnverified, CreatedAt: t0})
	if !errors.Is(err, auth.ErrEmailTaken) {
		t.Fatalf("got %v", err)
	}
}

func usersConcurrentCreate(t *testing.T, s Stores) {
	var wins, taken, other atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			switch err := s.Users.Create(ctx, auth.User{ID: id(), Email: "race@example.com", PasswordHash: "x", Status: auth.StatusUnverified, CreatedAt: t0}); {
			case err == nil:
				wins.Add(1)
			case errors.Is(err, auth.ErrEmailTaken):
				taken.Add(1)
			default:
				other.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 || taken.Load() != 15 || other.Load() != 0 {
		t.Fatalf("wins=%d taken=%d other=%d: two requests must never both create the account", wins.Load(), taken.Load(), other.Load())
	}
}

func usersNotFound(t *testing.T, s Stores) {
	if _, err := s.Users.ByEmail(ctx, "nobody@example.com"); !errors.Is(err, auth.ErrNotFound) {
		t.Errorf("ByEmail: %v", err)
	}
	if _, err := s.Users.ByID(ctx, id()); !errors.Is(err, auth.ErrNotFound) {
		t.Errorf("ByID: %v", err)
	}
}

func usersUpdate(t *testing.T, s Stores) {
	u := mkUser(t, s, "alice@example.com")
	hash, status := "new-hash", auth.StatusLocked
	if err := s.Users.Update(ctx, u.ID, auth.UserUpdate{PasswordHash: &hash, Status: &status}); err != nil {
		t.Fatal(err)
	}
	got, _ := s.Users.ByID(ctx, u.ID)
	if got.PasswordHash != "new-hash" || got.Status != auth.StatusLocked || got.Email != "alice@example.com" || got.DeletedAt != nil {
		t.Errorf("after update: %+v", got)
	}
	email, del, deleted := "alice2@example.com", t0.Add(time.Hour), auth.StatusDeleted
	if err := s.Users.Update(ctx, u.ID, auth.UserUpdate{Email: &email, Status: &deleted, DeletedAt: &del}); err != nil {
		t.Fatal(err)
	}
	got, _ = s.Users.ByID(ctx, u.ID)
	if got.Email != email || got.DeletedAt == nil || got.PasswordHash != "new-hash" || got.Status != auth.StatusDeleted {
		t.Errorf("after second update: %+v", got)
	}
	eq(t, "DeletedAt", *got.DeletedAt, del)
	if _, err := s.Users.ByEmail(ctx, "alice@example.com"); !errors.Is(err, auth.ErrNotFound) {
		t.Error("the old address still finds the user")
	}
	if g, err := s.Users.ByEmail(ctx, email); err != nil || g.ID != u.ID {
		t.Errorf("the new address does not find the user: %v", err)
	}
	if err := s.Users.Update(ctx, u.ID, auth.UserUpdate{}); err != nil {
		t.Errorf("empty update: %v", err)
	}
}

func usersUpdateTaken(t *testing.T, s Stores) {
	a := mkUser(t, s, "alice@example.com")
	mkUser(t, s, "bob@example.com")
	email, hash := "bob@example.com", "should-not-be-applied"
	if err := s.Users.Update(ctx, a.ID, auth.UserUpdate{Email: &email, PasswordHash: &hash}); !errors.Is(err, auth.ErrEmailTaken) {
		t.Fatalf("got %v", err)
	}
	got, _ := s.Users.ByID(ctx, a.ID)
	if got.Email != "alice@example.com" || got.PasswordHash == hash {
		t.Errorf("a failed update was partly applied: %+v", got)
	}
}

func usersUpdateUnknown(t *testing.T, s Stores) {
	h := "x"
	if err := s.Users.Update(ctx, id(), auth.UserUpdate{PasswordHash: &h}); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("got %v", err)
	}
}

func usersPurge(t *testing.T, s Stores) {
	deleted := auth.StatusDeleted
	old, recent, live := mkUser(t, s, "old@example.com"), mkUser(t, s, "recent@example.com"), mkUser(t, s, "live@example.com")
	oldSess := mkSession(t, s, old.ID, id())
	at := func(d time.Duration) *time.Time { x := t0.Add(d); return &x }
	_ = s.Users.Update(ctx, old.ID, auth.UserUpdate{Status: &deleted, DeletedAt: at(-48 * time.Hour)})
	_ = s.Users.Update(ctx, recent.ID, auth.UserUpdate{Status: &deleted, DeletedAt: at(-time.Hour)})

	n, err := s.Purger.PurgeDeleted(ctx, t0.Add(-24*time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("purged %d, %v; want 1", n, err)
	}
	if _, err := s.Users.ByID(ctx, old.ID); !errors.Is(err, auth.ErrNotFound) {
		t.Error("old deleted user still stored")
	}
	for name, u := range map[string]auth.User{"recently deleted": recent, "active": live} {
		if _, err := s.Users.ByID(ctx, u.ID); err != nil {
			t.Errorf("%s user was purged: %v", name, err)
		}
	}
	if s.CascadesOnPurge {
		if _, err := s.Sessions.ByID(ctx, oldSess.ID); !errors.Is(err, auth.ErrNotFound) {
			t.Error("the purged user's session survived")
		}
	}
	if n, _ := s.Purger.PurgeDeleted(ctx, t0.Add(-24*time.Hour)); n != 0 {
		t.Errorf("second purge removed %d", n)
	}
}

func sessionsCreateFetch(t *testing.T, s Stores) {
	u := mkUser(t, s, "alice@example.com")
	sess := mkSession(t, s, u.ID, "fam1")
	got, err := s.Sessions.ByID(ctx, sess.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.UserID != u.ID || got.FamilyID != "fam1" || got.Device != "dev" || got.IP != "203.0.113.9" || got.UserAgent != "ua" || got.Revoked() {
		t.Errorf("%+v", got)
	}
	eq(t, "CreatedAt", got.CreatedAt, t0)
	eq(t, "ExpiresAt", got.ExpiresAt, t0.Add(time.Hour))
	if _, err := s.Sessions.ByID(ctx, id()); !errors.Is(err, auth.ErrNotFound) {
		t.Errorf("unknown session: %v", err)
	}
}

func sessionsRevoke(t *testing.T, s Stores) {
	u := mkUser(t, s, "alice@example.com")
	sess := mkSession(t, s, u.ID, id())
	first, second := t0.Add(time.Minute), t0.Add(time.Hour)
	if err := s.Sessions.Revoke(ctx, sess.ID, first); err != nil {
		t.Fatal(err)
	}
	if err := s.Sessions.Revoke(ctx, sess.ID, second); err != nil {
		t.Fatalf("second revoke: %v", err)
	}
	got, _ := s.Sessions.ByID(ctx, sess.ID)
	if !got.Revoked() {
		t.Fatal("not revoked")
	}
	eq(t, "RevokedAt (the first revocation must win)", *got.RevokedAt, first)
	if err := s.Sessions.Revoke(ctx, id(), first); !errors.Is(err, auth.ErrNotFound) {
		t.Errorf("unknown session: %v", err)
	}
}

func sessionsRevokeFamily(t *testing.T, s Stores) {
	u := mkUser(t, s, "alice@example.com")
	a1, a2, b := mkSession(t, s, u.ID, "famA"), mkSession(t, s, u.ID, "famA"), mkSession(t, s, u.ID, "famB")
	if err := s.Sessions.RevokeFamily(ctx, "famA", t0); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]struct {
		id      string
		revoked bool
	}{"a1": {a1.ID, true}, "a2": {a2.ID, true}, "b": {b.ID, false}} {
		got, _ := s.Sessions.ByID(ctx, want.id)
		if got.Revoked() != want.revoked {
			t.Errorf("%s revoked=%v, want %v", name, got.Revoked(), want.revoked)
		}
	}
	if err := s.Sessions.RevokeFamily(ctx, "no-such-family", t0); err != nil {
		t.Errorf("unknown family: %v", err)
	}
}

func sessionsRevokeUser(t *testing.T, s Stores) {
	alice, bob := mkUser(t, s, "alice@example.com"), mkUser(t, s, "bob@example.com")
	keep, other, bobs := mkSession(t, s, alice.ID, id()), mkSession(t, s, alice.ID, id()), mkSession(t, s, bob.ID, id())
	if err := s.Sessions.RevokeUser(ctx, alice.ID, keep.ID, t0); err != nil {
		t.Fatal(err)
	}
	state := func(sid string) bool { got, _ := s.Sessions.ByID(ctx, sid); return got.Revoked() }
	if state(keep.ID) || !state(other.ID) || state(bobs.ID) {
		t.Errorf("keep=%v other=%v bobs=%v; want false true false", state(keep.ID), state(other.ID), state(bobs.ID))
	}
	if err := s.Sessions.RevokeUser(ctx, alice.ID, "", t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if !state(keep.ID) || state(bobs.ID) {
		t.Error("revoking all of one user's sessions must reach every one of them and nobody else's")
	}
}

func mkRefresh(t *testing.T, s Stores, u auth.User, sess auth.Session, hash string) auth.RefreshToken {
	t.Helper()
	rt := auth.RefreshToken{Hash: hash, SessionID: sess.ID, FamilyID: sess.FamilyID, UserID: u.ID, CreatedAt: t0, ExpiresAt: t0.Add(time.Hour)}
	if err := s.Refresh.Insert(ctx, rt); err != nil {
		t.Fatal(err)
	}
	return rt
}

func refreshConsumeOnce(t *testing.T, s Stores) {
	u := mkUser(t, s, "alice@example.com")
	sess := mkSession(t, s, u.ID, "fam")
	want := mkRefresh(t, s, u, sess, "hash-1")

	got, err := s.Refresh.Consume(ctx, "hash-1", t0.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if got.Hash != want.Hash || got.SessionID != sess.ID || got.FamilyID != "fam" || got.UserID != u.ID {
		t.Errorf("%+v", got)
	}
	eq(t, "ExpiresAt", got.ExpiresAt, want.ExpiresAt)

	again, err := s.Refresh.Consume(ctx, "hash-1", t0.Add(2*time.Minute))
	if !errors.Is(err, auth.ErrTokenUsed) {
		t.Fatalf("second consume: %v", err)
	}
	if again.FamilyID != "fam" || again.UserID != u.ID || again.SessionID != sess.ID || again.UsedAt == nil {
		t.Errorf("the used token must come back with its session and family so reuse can be acted on: %+v", again)
	}
	eq(t, "UsedAt (the first use)", *again.UsedAt, t0.Add(time.Minute))
	if _, err := s.Refresh.Consume(ctx, "no-such-hash", t0); !errors.Is(err, auth.ErrNotFound) {
		t.Errorf("unknown token: %v", err)
	}
}

func refreshConcurrent(t *testing.T, s Stores) {
	u := mkUser(t, s, "alice@example.com")
	sess := mkSession(t, s, u.ID, "fam")
	mkRefresh(t, s, u, sess, "contested")
	var ok, used, other atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			switch _, err := s.Refresh.Consume(ctx, "contested", t0); {
			case err == nil:
				ok.Add(1)
			case errors.Is(err, auth.ErrTokenUsed):
				used.Add(1)
			default:
				other.Add(1)
			}
		}()
	}
	wg.Wait()
	if ok.Load() != 1 || used.Load() != 15 || other.Load() != 0 {
		t.Fatalf("ok=%d used=%d other=%d: a refresh token must work exactly once", ok.Load(), used.Load(), other.Load())
	}
}

func tokensPurpose(t *testing.T, s Stores) {
	u := mkUser(t, s, "alice@example.com")
	tok := auth.OneTimeToken{Hash: "th", Purpose: auth.PurposeChangeEmail, UserID: u.ID, Data: "new@example.com", ExpiresAt: t0.Add(time.Hour)}
	if err := s.Tokens.Put(ctx, tok); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Tokens.Consume(ctx, auth.PurposeResetPassword, "th", t0); !errors.Is(err, auth.ErrNotFound) {
		t.Fatalf("wrong purpose: %v", err)
	}
	got, err := s.Tokens.Consume(ctx, auth.PurposeChangeEmail, "th", t0)
	if err != nil {
		t.Fatalf("a failed attempt with the wrong purpose used the token up: %v", err)
	}
	if got.UserID != u.ID || got.Data != "new@example.com" || got.Purpose != auth.PurposeChangeEmail {
		t.Errorf("%+v", got)
	}
	eq(t, "ExpiresAt", got.ExpiresAt, tok.ExpiresAt)
	if _, err := s.Tokens.Consume(ctx, auth.PurposeChangeEmail, "th", t0); !errors.Is(err, auth.ErrTokenUsed) {
		t.Errorf("second consume: %v", err)
	}
	if _, err := s.Tokens.Consume(ctx, auth.PurposeChangeEmail, "nope", t0); !errors.Is(err, auth.ErrNotFound) {
		t.Errorf("unknown: %v", err)
	}
}

func tokensConcurrent(t *testing.T, s Stores) {
	u := mkUser(t, s, "alice@example.com")
	_ = s.Tokens.Put(ctx, auth.OneTimeToken{Hash: "contested", Purpose: auth.PurposeResetPassword, UserID: u.ID, ExpiresAt: t0.Add(time.Hour)})
	var ok, used, other atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			switch _, err := s.Tokens.Consume(ctx, auth.PurposeResetPassword, "contested", t0); {
			case err == nil:
				ok.Add(1)
			case errors.Is(err, auth.ErrTokenUsed):
				used.Add(1)
			default:
				other.Add(1)
			}
		}()
	}
	wg.Wait()
	if ok.Load() != 1 || used.Load() != 15 || other.Load() != 0 {
		t.Fatalf("ok=%d used=%d other=%d: a reset link must work exactly once", ok.Load(), used.Load(), other.Load())
	}
}
