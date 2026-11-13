package auth

import (
	"errors"
	"fmt"
	"time"
)

// Errors for callers. Match them with errors.Is, never by text.
var (
	// ErrInvalidCredentials is the one answer to every failed login: unknown email, wrong
	// password, locked, unverified or deleted account. The reason is logged, never returned.
	ErrInvalidCredentials = errors.New("auth: invalid credentials")
	// ErrInvalidEmail means the email address is not usable. Safe to show: it says nothing about accounts.
	ErrInvalidEmail = errors.New("auth: invalid email address")
	// ErrRateLimited means too many recent failures. It is a *RateLimitedError carrying the wait.
	ErrRateLimited = errors.New("auth: too many attempts")
	// ErrMFARequired means the password was right but a second factor is needed (not built yet).
	ErrMFARequired = errors.New("auth: second factor required")
	// ErrInvalidToken is the one answer to every bad bearer token: unknown, expired, used,
	// revoked, malformed. Answer 401 and nothing more.
	ErrInvalidToken = errors.New("auth: invalid or expired token")
	// ErrTokenReuse is a refresh token that was already used. The session is revoked as a
	// side effect. It also matches ErrInvalidToken, so a transport that only checks for
	// that still answers correctly; check ErrTokenReuse first to raise an alert.
	ErrTokenReuse = fmt.Errorf("auth: refresh token reuse detected: %w", ErrInvalidToken)
)

// Errors a store returns. They are part of the store contract (see ports.go).
var (
	ErrNotFound   = errors.New("auth: not found")
	ErrEmailTaken = errors.New("auth: email already registered")
	ErrTokenUsed  = errors.New("auth: token already used")
)

// RateLimitedError is returned when the limiter says wait.
type RateLimitedError struct{ RetryAfter time.Duration }

func (e *RateLimitedError) Error() string {
	return fmt.Sprintf("auth: too many attempts, retry after %s", e.RetryAfter.Round(time.Second))
}

// Is makes errors.Is(err, ErrRateLimited) true.
func (e *RateLimitedError) Is(target error) bool { return target == ErrRateLimited }
