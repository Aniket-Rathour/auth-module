package auth

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Aniket-Rathour/auth-module/internal/secret"
)

// Refresh exchanges a refresh token for a new pair of tokens.
//
// Rotation: the presented token is marked used and a new one is issued in the same session.
// Reuse detection: if the presented token was already used, someone has a copy they
// should not (or two clients raced with the same token). The whole session is revoked,
// an alert-level log line is written, and ErrTokenReuse is returned. The honest client
// has to log in again; that is the price of closing the hole.
//
// Every other failure (unknown, expired, revoked session, disabled account) is ErrInvalidToken.
func (s *Service) Refresh(ctx context.Context, rawRefresh string, ci ClientInfo) (Tokens, error) {
	now := s.clock.Now()
	var (
		tokens  Tokens
		reused  *RefreshToken
		outcome error
	)
	// Consuming the old token, issuing the new one and (on reuse) revoking the session happen
	// together or not at all. Expected failures commit: a consumed token or a revoked session
	// must stay that way. Only infrastructure errors roll back.
	err := s.atomic(ctx, func(ctx context.Context) error {
		tokens, reused, outcome = s.rotate(ctx, secret.Hash(rawRefresh), now)
		if outcome != nil && !errors.Is(outcome, ErrInvalidToken) {
			return outcome
		}
		return nil
	})
	if err != nil {
		return Tokens{}, err
	}
	if reused != nil {
		s.emit(ctx, EventRefreshReuse, ci, reused.UserID, reused.SessionID, "")
	}
	return tokens, outcome
}

// rotate is the body of Refresh. It returns the used token when it detects reuse.
func (s *Service) rotate(ctx context.Context, hash string, now time.Time) (Tokens, *RefreshToken, error) {
	rt, err := s.d.Refresh.Consume(ctx, hash, now)
	switch {
	case errors.Is(err, ErrNotFound):
		return Tokens{}, nil, ErrInvalidToken
	case errors.Is(err, ErrTokenUsed):
		if rerr := s.d.Sessions.RevokeFamily(ctx, rt.FamilyID, now); rerr != nil {
			return Tokens{}, nil, fmt.Errorf("auth: revoke session family after token reuse: %w", rerr)
		}
		return Tokens{}, &rt, ErrTokenReuse
	case err != nil:
		return Tokens{}, nil, fmt.Errorf("auth: consume refresh token: %w", err)
	}
	if !now.Before(rt.ExpiresAt) {
		return Tokens{}, nil, ErrInvalidToken
	}
	sess, err := s.liveSession(ctx, rt.SessionID, now)
	if err != nil {
		return Tokens{}, nil, err
	}
	u, err := s.d.Users.ByID(ctx, sess.UserID)
	switch {
	case errors.Is(err, ErrNotFound):
		return Tokens{}, nil, ErrInvalidToken
	case err != nil:
		return Tokens{}, nil, fmt.Errorf("auth: load user: %w", err)
	case u.Status != StatusActive:
		if rerr := s.d.Sessions.Revoke(ctx, sess.ID, now); rerr != nil {
			return Tokens{}, nil, fmt.Errorf("auth: revoke session of a disabled account: %w", rerr)
		}
		return Tokens{}, nil, ErrInvalidToken
	}
	tokens, err := s.issue(ctx, sess, u.Roles, now)
	return tokens, nil, err
}

// Profile returns the account data a logged-in user may see about themselves. ErrInvalidToken
// if the account is gone.
func (s *Service) Profile(ctx context.Context, userID string) (Profile, error) {
	u, err := s.d.Users.ByID(ctx, userID)
	switch {
	case errors.Is(err, ErrNotFound):
		return Profile{}, ErrInvalidToken
	case err != nil:
		return Profile{}, fmt.Errorf("auth: load user: %w", err)
	}
	return Profile{ID: u.ID, Email: u.Email, Status: u.Status, Roles: u.Roles, MFAEnabled: u.MFAEnabled, CreatedAt: u.CreatedAt}, nil
}

// Logout ends the session on the server. Its access token stops working at the next
// Authenticate, and its refresh tokens stop working at once. Logging out a session that
// does not exist or already ended is not an error.
func (s *Service) Logout(ctx context.Context, sessionID string, ci ClientInfo) error {
	if err := s.d.Sessions.Revoke(ctx, sessionID, s.clock.Now()); err != nil && !errors.Is(err, ErrNotFound) {
		return fmt.Errorf("auth: revoke session: %w", err)
	}
	var userID string
	if sess, err := s.d.Sessions.ByID(ctx, sessionID); err == nil {
		userID = sess.UserID
	}
	s.emit(ctx, EventLogout, ci, userID, sessionID, "")
	return nil
}

// Authenticate turns an access token into the caller's identity. It checks the signature
// and claims, and then that the session has not been revoked or run past its end, which
// is what makes logout and reuse detection take effect before the token expires. Every
// failure is ErrInvalidToken. It costs one session lookup per call; put a short cache in
// front of SessionStore if that matters.
func (s *Service) Authenticate(ctx context.Context, rawAccess string) (Principal, error) {
	now := s.clock.Now()
	claims, err := s.d.Access.Verify(rawAccess, now)
	if err != nil {
		return Principal{}, ErrInvalidToken
	}
	sess, err := s.liveSession(ctx, claims.SessionID, now)
	if err != nil {
		return Principal{}, err
	}
	if sess.UserID != claims.Subject {
		return Principal{}, ErrInvalidToken
	}
	return Principal{UserID: claims.Subject, SessionID: claims.SessionID, Roles: claims.Roles}, nil
}

// ConfirmPassword is the step-up check: before a sensitive action (change email, change
// password, delete account) the caller asks the logged-in user for their password again,
// so a stolen session alone cannot do it. It returns nil if pw is right for userID, and
// ErrInvalidCredentials for every other reason (wrong password, unknown, locked or deleted
// account). Attempts are rate limited per user and per IP, like logins, and return a
// *RateLimitedError when blocked.
func (s *Service) ConfirmPassword(ctx context.Context, userID, pw string, ci ClientInfo) error {
	ipKey, acctKey := "stepup:ip:"+orUnknown(ci.IP), "stepup:acct:"+userID
	if err := s.checkLimit(ctx, ci, ipKey, acctKey); err != nil {
		return err
	}
	fail := func(reason string) error {
		s.recordFailure(ctx, ipKey, acctKey, true)
		s.emit(ctx, EventStepUpFailed, ci, userID, "", reason)
		return ErrInvalidCredentials
	}
	u, err := s.d.Users.ByID(ctx, userID)
	switch {
	case errors.Is(err, ErrNotFound):
		s.d.Hasher.Dummy(pw)
		return fail("unknown_user")
	case err != nil:
		return fmt.Errorf("auth: load user: %w", err)
	}
	if !s.d.Hasher.Verify(pw, u.PasswordHash) {
		return fail("wrong_password")
	}
	if u.Status != StatusActive {
		return fail("status_" + string(u.Status))
	}
	if err := s.d.Limiter.Reset(ctx, acctKey); err != nil {
		s.log.ErrorContext(ctx, "step-up: could not reset the failure counter", "user_id", userID, "error", err)
	}
	return nil
}

// liveSession loads a session and returns ErrInvalidToken unless it is neither revoked nor expired.
func (s *Service) liveSession(ctx context.Context, id string, now time.Time) (Session, error) {
	sess, err := s.d.Sessions.ByID(ctx, id)
	switch {
	case errors.Is(err, ErrNotFound):
		return Session{}, ErrInvalidToken
	case err != nil:
		return Session{}, fmt.Errorf("auth: load session: %w", err)
	case sess.Revoked(), !now.Before(sess.ExpiresAt):
		return Session{}, ErrInvalidToken
	}
	return sess, nil
}
