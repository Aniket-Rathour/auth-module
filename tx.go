package auth

import (
	"context"
	"time"
)

// Transactor runs a function so that every store call made with the context it passes
// down is part of one atomic unit: all of it is kept, or (if fn returns an error) none of it.
// The Postgres adapter implements it with a database transaction. The in-memory fakes need no
// transactor.
//
// The core uses it where a half-finished operation would be unsafe: rotating a refresh token
// (consume the old, store the new, or on reuse revoke the session), a password reset
// (consume the link, change the password, end every session), changing a password, changing
// an email, deleting an account, creating an account with its verification token, and
// starting a session. Emails and audit events are sent after the unit commits.
//
// A call to InTx inside another one joins it.
type Transactor interface {
	InTx(ctx context.Context, fn func(ctx context.Context) error) error
}

// WithTransactor makes the multi-step operations atomic. Strongly recommended with any real database.
func WithTransactor(t Transactor) Option {
	return func(s *Service) { s.tx = t }
}

// atomic runs fn in a transaction when there is a Transactor, and plainly when there is not.
func (s *Service) atomic(ctx context.Context, fn func(ctx context.Context) error) error {
	if s.tx == nil {
		return fn(ctx)
	}
	return s.tx.InTx(ctx, fn)
}

// Profile is what a logged-in user may see about their own account.
type Profile struct {
	ID         string
	Email      string
	Status     Status
	Roles      []string
	MFAEnabled bool
	CreatedAt  time.Time
}
