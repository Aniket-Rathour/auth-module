// Package authtest has in-memory fakes of every port in package auth, for tests.
// They are correct enough to test the core against (atomic where the contract says
// atomic, safe for concurrent use) but are not meant for production.
package authtest

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	auth "github.com/Aniket-Rathour/auth-module"
)

// The fakes must keep satisfying the ports.
var (
	_ auth.UserStore      = (*Users)(nil)
	_ auth.AccountPurger  = (*Users)(nil)
	_ auth.SessionStore   = (*Sessions)(nil)
	_ auth.RefreshStore   = (*Refresh)(nil)
	_ auth.TokenStore     = (*Tokens)(nil)
	_ auth.Mailer         = (*Mailer)(nil)
	_ auth.RateLimiter    = (*Limiter)(nil)
	_ auth.PasswordHasher = (*Hasher)(nil)
	_ auth.Clock          = (*Clock)(nil)
)

// Clock is a clock that only moves when told to.
type Clock struct {
	mu  sync.Mutex
	now time.Time
}

func NewClock(start time.Time) *Clock { return &Clock{now: start} }

func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *Clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// Users is an in-memory auth.UserStore.
type Users struct {
	mu      sync.Mutex
	byID    map[string]auth.User
	byEmail map[string]string
}

func NewUsers() *Users { return &Users{byID: map[string]auth.User{}, byEmail: map[string]string{}} }

func (s *Users) Create(_ context.Context, u auth.User) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, taken := s.byEmail[u.Email]; taken {
		return auth.ErrEmailTaken
	}
	s.byID[u.ID] = u
	s.byEmail[u.Email] = u.ID
	return nil
}

func (s *Users) ByEmail(_ context.Context, email string) (auth.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, ok := s.byEmail[email]
	if !ok {
		return auth.User{}, auth.ErrNotFound
	}
	return s.byID[id], nil
}

func (s *Users) ByID(_ context.Context, id string) (auth.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.byID[id]
	if !ok {
		return auth.User{}, auth.ErrNotFound
	}
	return u, nil
}

func (s *Users) update(id string, f func(*auth.User)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.byID[id]
	if !ok {
		return auth.ErrNotFound
	}
	f(&u)
	s.byID[id] = u
	return nil
}

// Update applies the non-nil fields all at once, or none of them if the email is taken.
func (s *Users) Update(_ context.Context, id string, up auth.UserUpdate) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.byID[id]
	if !ok {
		return auth.ErrNotFound
	}
	if up.Email != nil && *up.Email != u.Email {
		if _, taken := s.byEmail[*up.Email]; taken {
			return auth.ErrEmailTaken
		}
		delete(s.byEmail, u.Email)
		s.byEmail[*up.Email] = id
		u.Email = *up.Email
	}
	if up.PasswordHash != nil {
		u.PasswordHash = *up.PasswordHash
	}
	if up.Status != nil {
		u.Status = *up.Status
	}
	if up.DeletedAt != nil {
		u.DeletedAt = up.DeletedAt
	}
	s.byID[id] = u
	return nil
}

// PurgeDeleted implements auth.AccountPurger.
func (s *Users) PurgeDeleted(_ context.Context, before time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for id, u := range s.byID {
		if u.Status == auth.StatusDeleted && u.DeletedAt != nil && u.DeletedAt.Before(before) {
			delete(s.byID, id)
			delete(s.byEmail, u.Email)
			n++
		}
	}
	return n, nil
}

// Modify changes a stored user directly (to set up a locked account, roles, MFA...).
func (s *Users) Modify(id string, f func(*auth.User)) error { return s.update(id, f) }

// Count is the number of stored users.
func (s *Users) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.byID)
}

// Sessions is an in-memory auth.SessionStore.
type Sessions struct {
	mu sync.Mutex
	m  map[string]auth.Session
}

func NewSessions() *Sessions { return &Sessions{m: map[string]auth.Session{}} }

func (s *Sessions) Create(_ context.Context, sess auth.Session) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[sess.ID] = sess
	return nil
}

func (s *Sessions) ByID(_ context.Context, id string) (auth.Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.m[id]
	if !ok {
		return auth.Session{}, auth.ErrNotFound
	}
	return sess, nil
}

func (s *Sessions) Revoke(_ context.Context, id string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.m[id]
	if !ok {
		return auth.ErrNotFound
	}
	if sess.RevokedAt == nil {
		sess.RevokedAt = &at
		s.m[id] = sess
	}
	return nil
}

func (s *Sessions) RevokeFamily(_ context.Context, familyID string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, sess := range s.m {
		if sess.FamilyID == familyID && sess.RevokedAt == nil {
			sess.RevokedAt = &at
			s.m[id] = sess
		}
	}
	return nil
}

func (s *Sessions) RevokeUser(_ context.Context, userID, exceptID string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, sess := range s.m {
		if sess.UserID == userID && id != exceptID && sess.RevokedAt == nil {
			sess.RevokedAt = &at
			s.m[id] = sess
		}
	}
	return nil
}

// All returns every stored session.
func (s *Sessions) All() []auth.Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]auth.Session, 0, len(s.m))
	for _, sess := range s.m {
		out = append(out, sess)
	}
	return out
}

// Refresh is an in-memory auth.RefreshStore. Consume is atomic.
type Refresh struct {
	mu sync.Mutex
	m  map[string]auth.RefreshToken
}

func NewRefresh() *Refresh { return &Refresh{m: map[string]auth.RefreshToken{}} }

func (s *Refresh) Insert(_ context.Context, t auth.RefreshToken) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[t.Hash] = t
	return nil
}

func (s *Refresh) Consume(_ context.Context, hash string, at time.Time) (auth.RefreshToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.m[hash]
	if !ok {
		return auth.RefreshToken{}, auth.ErrNotFound
	}
	if t.UsedAt != nil {
		return t, auth.ErrTokenUsed
	}
	t.UsedAt = &at
	s.m[hash] = t
	return t, nil
}

// Tokens is an in-memory auth.TokenStore. Consume is atomic.
type Tokens struct {
	mu sync.Mutex
	m  map[string]auth.OneTimeToken
	u  map[string]bool
}

func NewTokens() *Tokens {
	return &Tokens{m: map[string]auth.OneTimeToken{}, u: map[string]bool{}}
}

func (s *Tokens) Put(_ context.Context, t auth.OneTimeToken) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[t.Hash] = t
	return nil
}

func (s *Tokens) Consume(_ context.Context, p auth.Purpose, hash string, _ time.Time) (auth.OneTimeToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.m[hash]
	if !ok || t.Purpose != p {
		return auth.OneTimeToken{}, auth.ErrNotFound
	}
	if s.u[hash] {
		return t, auth.ErrTokenUsed
	}
	s.u[hash] = true
	return t, nil
}

// Kinds of message the Mailer records.
const (
	KindVerify      = "verify"
	KindReset       = "reset"
	KindEmailChange = "email_change"
	KindNotice      = "notice" // Token holds the notice name
)

// Sent is one message captured by Mailer. Token is the raw link token (or the notice name).
type Sent struct{ Kind, To, Token string }

// Mailer records what would have been sent.
type Mailer struct {
	mu   sync.Mutex
	sent []Sent
	Err  error // returned from every send when set
}

func NewMailer() *Mailer { return &Mailer{} }

func (m *Mailer) record(kind, to, token string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Err != nil {
		return m.Err
	}
	m.sent = append(m.sent, Sent{Kind: kind, To: to, Token: token})
	return nil
}

func (m *Mailer) SendVerification(_ context.Context, to, raw string) error {
	return m.record(KindVerify, to, raw)
}
func (m *Mailer) SendPasswordReset(_ context.Context, to, raw string) error {
	return m.record(KindReset, to, raw)
}
func (m *Mailer) SendEmailChange(_ context.Context, to, raw string) error {
	return m.record(KindEmailChange, to, raw)
}
func (m *Mailer) SendNotice(_ context.Context, to string, n auth.Notice) error {
	return m.record(KindNotice, to, string(n))
}

// Sent returns every message, oldest first.
func (m *Mailer) Sent() []Sent {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Sent(nil), m.sent...)
}

// Of returns the messages of one kind, oldest first.
func (m *Mailer) Of(kind string) []Sent {
	var out []Sent
	for _, s := range m.Sent() {
		if s.Kind == kind {
			out = append(out, s)
		}
	}
	return out
}

// Limiter blocks a key for Window after MaxFails failures inside that window. It is a
// plain fixed-window counter: enough to test the core, not a design for production.
type Limiter struct {
	MaxFails int
	Window   time.Duration
	Err      error // returned from every call when set, to test fail-closed behaviour

	clock auth.Clock
	mu    sync.Mutex
	state map[string]*window
}

type window struct {
	start time.Time
	fails int
}

func NewLimiter(clock auth.Clock, maxFails int, win time.Duration) *Limiter {
	return &Limiter{MaxFails: maxFails, Window: win, clock: clock, state: map[string]*window{}}
}

func (l *Limiter) Allow(_ context.Context, key string) (auth.Decision, error) {
	if l.Err != nil {
		return auth.Decision{}, l.Err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.clock.Now()
	w := l.state[key]
	if w == nil || now.Sub(w.start) >= l.Window || w.fails < l.MaxFails {
		return auth.Decision{Allowed: true}, nil
	}
	return auth.Decision{RetryAfter: w.start.Add(l.Window).Sub(now)}, nil
}

func (l *Limiter) Fail(_ context.Context, key string) error {
	if l.Err != nil {
		return l.Err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.clock.Now()
	w := l.state[key]
	if w == nil || now.Sub(w.start) >= l.Window {
		w = &window{start: now}
		l.state[key] = w
	}
	w.fails++
	return nil
}

func (l *Limiter) Reset(_ context.Context, key string) error {
	if l.Err != nil {
		return l.Err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.state, key)
	return nil
}

// Hasher is a fast stand-in for password hashing: not secure, but it behaves like the real one
// where the core can see (verify, rehash flag, dummy call) and it counts how often it ran.
type Hasher struct {
	Hashes, Verifies, Dummies atomic.Int64
}

func NewHasher() *Hasher { return &Hasher{} }

func sum(pw string) string { h := sha256.Sum256([]byte(pw)); return hex.EncodeToString(h[:]) }

func (h *Hasher) Hash(pw string) (string, error) {
	h.Hashes.Add(1)
	return "fake$v1$" + sum(pw), nil
}

// LegacyHash makes a hash in the "old" format, which NeedsRehash reports as outdated.
func (h *Hasher) LegacyHash(pw string) string { return "fake$v0$" + sum(pw) }

func (h *Hasher) Verify(pw, encoded string) bool {
	h.Verifies.Add(1)
	_, digest, ok := strings.Cut(strings.TrimPrefix(encoded, "fake$"), "$")
	return ok && digest == sum(pw)
}

func (h *Hasher) NeedsRehash(encoded string) bool { return strings.HasPrefix(encoded, "fake$v0$") }

func (h *Hasher) Dummy(string) { h.Dummies.Add(1) }

// Auditor records audit events.
type Auditor struct {
	mu     sync.Mutex
	events []auth.Event
	Err    error // returned from Record when set
}

func NewAuditor() *Auditor { return &Auditor{} }

func (a *Auditor) Record(_ context.Context, e auth.Event) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, e)
	return a.Err
}

// Events returns everything recorded, oldest first.
func (a *Auditor) Events() []auth.Event {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]auth.Event(nil), a.events...)
}

// Of returns the events of one type.
func (a *Auditor) Of(t auth.EventType) []auth.Event {
	var out []auth.Event
	for _, e := range a.Events() {
		if e.Type == t {
			out = append(out, e)
		}
	}
	return out
}

var _ auth.Auditor = (*Auditor)(nil)

// Tx is an auth.Transactor that only records what happened to each atomic unit: the fakes
// cannot undo writes, but the core's commit and rollback decisions can still be checked.
// A real database is tested in package postgres.
type Tx struct {
	mu      sync.Mutex
	results []error
}

func (t *Tx) InTx(ctx context.Context, fn func(ctx context.Context) error) error {
	err := fn(ctx)
	t.mu.Lock()
	t.results = append(t.results, err)
	t.mu.Unlock()
	return err
}

// Results returns, per unit run so far, nil for a commit or the error that rolled it back.
func (t *Tx) Results() []error {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]error(nil), t.results...)
}

var _ auth.Transactor = (*Tx)(nil)
