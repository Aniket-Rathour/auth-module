package auth

import (
	"context"
	"time"

	"github.com/Aniket-Rathour/auth-module/token"
)

// The interfaces below are the ports: everything the core needs from the outside world.
// They are small and live here, next to the code that uses them. The core imports no
// database, cache or HTTP package; adapters implement these. Fakes for tests are in
// package authtest.

// UserStore keeps accounts.
type UserStore interface {
	// Create stores a new user. It must return ErrEmailTaken if the email exists (enforced
	// by a unique constraint, not by a check-then-insert, so two requests cannot both win).
	Create(ctx context.Context, u User) error
	// ByEmail and ByID return ErrNotFound when there is no such user.
	ByEmail(ctx context.Context, email string) (User, error)
	ByID(ctx context.Context, id string) (User, error)
	// Update applies the non-nil fields in one atomic step. ErrNotFound if there is no
	// such user; ErrEmailTaken if the new email belongs to someone else.
	Update(ctx context.Context, id string, u UserUpdate) error
}

// AccountPurger deletes accounts for good once their retention period is over. Optional:
// give one to the Service with WithPurger if you want PurgeDeleted to work.
type AccountPurger interface {
	// PurgeDeleted removes users deleted before the cutoff, with their sessions and
	// tokens, and returns how many.
	PurgeDeleted(ctx context.Context, before time.Time) (int, error)
}

// SessionStore keeps sessions.
type SessionStore interface {
	Create(ctx context.Context, s Session) error
	// ByID returns ErrNotFound when there is no such session.
	ByID(ctx context.Context, id string) (Session, error)
	Revoke(ctx context.Context, id string, at time.Time) error
	// RevokeFamily revokes every session of the family.
	RevokeFamily(ctx context.Context, familyID string, at time.Time) error
	// RevokeUser revokes every live session of the user except exceptID (pass "" to revoke all).
	RevokeUser(ctx context.Context, userID, exceptID string, at time.Time) error
}

// RefreshStore keeps refresh tokens (by hash).
type RefreshStore interface {
	Insert(ctx context.Context, t RefreshToken) error
	// Consume marks the token used and returns it, in one atomic step, so two requests
	// presenting the same token cannot both succeed. If there is no such token it returns
	// ErrNotFound. If it was already used it returns the stored token and ErrTokenUsed.
	// In SQL: UPDATE ... SET used_at = $2 WHERE hash = $1 AND used_at IS NULL RETURNING ...
	Consume(ctx context.Context, hash string, at time.Time) (RefreshToken, error)
}

// TokenStore keeps single-use email tokens (by hash).
type TokenStore interface {
	Put(ctx context.Context, t OneTimeToken) error
	// Consume has the same contract as RefreshStore.Consume, for the given purpose.
	Consume(ctx context.Context, purpose Purpose, hash string, at time.Time) (OneTimeToken, error)
}

// Mailer sends the account emails. Raw tokens are passed in; the adapter builds the link.
// Every method should only queue the message and return: if one waits on an SMTP server,
// a request for an address that has an account takes visibly longer than one for an address
// that has none, which tells an attacker which addresses are registered.
type Mailer interface {
	SendVerification(ctx context.Context, to, rawToken string) error
	SendPasswordReset(ctx context.Context, to, rawToken string) error
	// SendEmailChange goes to the NEW address, so only its owner can confirm the change.
	SendEmailChange(ctx context.Context, to, rawToken string) error
	SendNotice(ctx context.Context, to string, n Notice) error
}

// Decision is the limiter's answer.
type Decision struct {
	Allowed    bool
	RetryAfter time.Duration // how long to wait, when not allowed
}

// RateLimiter counts failed attempts per key. Keys look like "login:ip:203.0.113.9" and
// "login:acct:alice@example.com"; the first part (login, stepup, resend, reset, emailchange)
// is the scope, so an adapter can give each scope its own thresholds. The core asks before an attempt (Allow), reports a
// failure (Fail), and clears the account key after a success (Reset). Backoff and
// window sizes are the adapter's business.
type RateLimiter interface {
	Allow(ctx context.Context, key string) (Decision, error)
	Fail(ctx context.Context, key string) error
	Reset(ctx context.Context, key string) error
}

// Clock tells the time. Tests use a clock they can move.
type Clock interface{ Now() time.Time }

// PasswordHasher is satisfied by *password.Hasher.
type PasswordHasher interface {
	Hash(pw string) (string, error)
	Verify(pw, encoded string) bool
	NeedsRehash(encoded string) bool
	Dummy(pw string)
}

// AccessTokens is satisfied by *token.Issuer.
type AccessTokens interface {
	Issue(sub, sid string, roles []string, now time.Time) (string, token.Claims, error)
	Verify(raw string, now time.Time) (token.Claims, error)
}

type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now().UTC() }
