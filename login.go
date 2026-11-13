package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Aniket-Rathour/auth-module/internal/secret"
)

// Login checks the credentials and starts a session.
//
// Every way of failing returns ErrInvalidCredentials: wrong password, no such account,
// invalid email, a locked, unverified or deleted account. The real reason goes to the
// log, not to the caller. The password hash is checked in every case (a dummy check when
// there is no account), so the failures also take about the same time.
//
// Two limiter keys are used: one for the client IP and one for the account name (even if
// no such account exists, so probing unknown names is limited too). When either is
// blocked, Login returns a *RateLimitedError before doing any work.
func (s *Service) Login(ctx context.Context, email, pw string, ci ClientInfo) (Tokens, error) {
	ipKey := "login:ip:" + orUnknown(ci.IP)
	normalized, emailErr := NormalizeEmail(email)
	acctKey := "login:acct:" + normalized

	if emailErr == nil {
		if err := s.checkLimit(ctx, ci, ipKey, acctKey); err != nil {
			return Tokens{}, err
		}
	} else if err := s.checkLimit(ctx, ci, ipKey); err != nil {
		return Tokens{}, err
	}

	fail := func(reason, userID string) (Tokens, error) {
		s.recordFailure(ctx, ipKey, acctKey, emailErr == nil)
		s.emit(ctx, EventLoginFailed, ci, userID, "", reason)
		return Tokens{}, ErrInvalidCredentials
	}

	if emailErr != nil {
		s.d.Hasher.Dummy(pw)
		return fail("invalid_email", "")
	}
	u, err := s.d.Users.ByEmail(ctx, normalized)
	switch {
	case errors.Is(err, ErrNotFound):
		s.d.Hasher.Dummy(pw)
		return fail("unknown_user", "")
	case err != nil:
		return Tokens{}, fmt.Errorf("auth: load user: %w", err)
	}

	passwordOK := s.d.Hasher.Verify(pw, u.PasswordHash) // always run, whatever the status
	if !passwordOK {
		return fail("wrong_password", u.ID)
	}
	if u.Status != StatusActive {
		return fail("status_"+string(u.Status), u.ID)
	}

	// Credentials are good from here on.
	if err := s.d.Limiter.Reset(ctx, acctKey); err != nil {
		s.log.ErrorContext(ctx, "login: could not reset the failure counter", "user_id", u.ID, "error", err)
	}
	s.upgradeHash(ctx, u, pw)

	if u.MFAEnabled {
		return Tokens{}, ErrMFARequired
	}
	tokens, err := s.startSession(ctx, u, ci)
	if err != nil {
		return Tokens{}, err
	}
	s.emit(ctx, EventLoginOK, ci, u.ID, tokens.SessionID, "")
	return tokens, nil
}

// checkLimit asks the limiter about every key and fails closed: if the limiter itself
// breaks, nobody logs in, because an attacker could otherwise break it on purpose.
func (s *Service) checkLimit(ctx context.Context, ci ClientInfo, keys ...string) error {
	var wait time.Duration
	blocked := false
	for _, k := range keys {
		d, err := s.d.Limiter.Allow(ctx, k)
		if err != nil {
			return fmt.Errorf("auth: rate limiter: %w", err)
		}
		if !d.Allowed {
			blocked = true
			wait = max(wait, d.RetryAfter)
		}
	}
	if blocked {
		scope, _, _ := strings.Cut(keys[0], ":")
		s.emit(ctx, EventRateLimited, ci, "", "", scope)
		return &RateLimitedError{RetryAfter: wait}
	}
	return nil
}

func (s *Service) recordFailure(ctx context.Context, ipKey, acctKey string, haveAcct bool) {
	keys := []string{ipKey}
	if haveAcct {
		keys = append(keys, acctKey)
	}
	for _, k := range keys {
		if err := s.d.Limiter.Fail(ctx, k); err != nil {
			s.log.ErrorContext(ctx, "login: could not record failure", "error", err)
		}
	}
}

// upgradeHash re-hashes the password with the current parameters when the stored hash is
// older. A failure here is logged and ignored: the login itself was fine.
func (s *Service) upgradeHash(ctx context.Context, u User, pw string) {
	if !s.d.Hasher.NeedsRehash(u.PasswordHash) {
		return
	}
	h, err := s.d.Hasher.Hash(pw)
	if err == nil {
		err = s.d.Users.Update(ctx, u.ID, UserUpdate{PasswordHash: &h})
	}
	if err != nil {
		s.log.ErrorContext(ctx, "login: password hash upgrade failed", "user_id", u.ID, "error", err)
	}
}

// startSession creates the session row and its first refresh token and signs an access token.
func (s *Service) startSession(ctx context.Context, u User, ci ClientInfo) (Tokens, error) {
	now := s.clock.Now()
	sess := Session{
		ID: secret.ID(), UserID: u.ID, FamilyID: secret.ID(),
		Device: ci.Device, IP: ci.IP, UserAgent: ci.UserAgent,
		CreatedAt: now, ExpiresAt: now.Add(s.cfg.SessionLifetime),
	}
	var tokens Tokens
	err := s.atomic(ctx, func(ctx context.Context) error {
		if err := s.d.Sessions.Create(ctx, sess); err != nil {
			return fmt.Errorf("auth: create session: %w", err)
		}
		var err error
		tokens, err = s.issue(ctx, sess, u.Roles, now)
		return err
	})
	return tokens, err
}

// issue mints a new refresh token for the session and a matching access token.
// The refresh token never outlives the session.
func (s *Service) issue(ctx context.Context, sess Session, roles []string, now time.Time) (Tokens, error) {
	rawRefresh, hash := secret.Token()
	exp := now.Add(s.cfg.RefreshLifetime)
	if exp.After(sess.ExpiresAt) {
		exp = sess.ExpiresAt
	}
	err := s.d.Refresh.Insert(ctx, RefreshToken{Hash: hash, SessionID: sess.ID, FamilyID: sess.FamilyID, UserID: sess.UserID, CreatedAt: now, ExpiresAt: exp})
	if err != nil {
		return Tokens{}, fmt.Errorf("auth: store refresh token: %w", err)
	}
	access, claims, err := s.d.Access.Issue(sess.UserID, sess.ID, roles, now)
	if err != nil {
		return Tokens{}, fmt.Errorf("auth: sign access token: %w", err)
	}
	return Tokens{AccessToken: access, AccessExpiresAt: claims.ExpiresAt, RefreshToken: rawRefresh, RefreshExpiresAt: exp, SessionID: sess.ID}, nil
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}
