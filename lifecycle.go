package auth

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/Aniket-Rathour/auth-module/internal/secret"
)

// This file is the account lifecycle: resending verification, password reset, changing
// password and email, deleting the account, and ending sessions in bulk.
//
// The rules, each with a test:
//   - Anything an anonymous caller can trigger (resend, reset request) answers the same
//     whether or not the address has an account, and is rate limited by address and by IP.
//   - Every emailed token is 256 random bits, stored as a hash, single use, short-lived,
//     and only works for its own purpose.
//   - Sensitive changes by a logged-in user (password, email, deletion) ask for the
//     current password again (ConfirmPassword).
//   - Changing the password ends other sessions; resetting it ends all of them. The owner
//     is told by email each time.

// ResendVerification sends a new verification link to an unverified account. It returns
// nil whether or not the address has an unverified account (so it cannot be used to look
// addresses up), counts every request against per-address and per-IP limits, and returns
// *RateLimitedError when those are used up.
func (s *Service) ResendVerification(ctx context.Context, email string, ci ClientInfo) error {
	email, err := NormalizeEmail(email)
	if err != nil {
		return err
	}
	if err := s.throttle(ctx, "resend", email, ci); err != nil {
		return err
	}
	u, ok, err := s.lookup(ctx, email)
	if err != nil || !ok || u.Status != StatusUnverified {
		return err
	}
	if s.queueLink(ctx, PurposeVerifyEmail, u.ID, "", s.cfg.VerifyLifetime, "resend_verification",
		func(raw string) error { return s.d.Mailer.SendVerification(ctx, u.Email, raw) }) {
		s.emit(ctx, EventVerificationSent, ci, u.ID, "", "")
	}
	return nil
}

// RequestPasswordReset emails a reset link to an active account. Like ResendVerification
// it answers nil for unknown addresses, locked or unverified accounts too, and is rate limited.
func (s *Service) RequestPasswordReset(ctx context.Context, email string, ci ClientInfo) error {
	email, err := NormalizeEmail(email)
	if err != nil {
		return err
	}
	if err := s.throttle(ctx, "reset", email, ci); err != nil {
		return err
	}
	u, ok, err := s.lookup(ctx, email)
	if err != nil || !ok || u.Status != StatusActive {
		return err
	}
	if s.queueLink(ctx, PurposeResetPassword, u.ID, "", s.cfg.ResetLifetime, "reset_requested",
		func(raw string) error { return s.d.Mailer.SendPasswordReset(ctx, u.Email, raw) }) {
		s.emit(ctx, EventResetRequested, ci, u.ID, "", "")
	}
	return nil
}

// ConfirmPasswordReset sets a new password using the emailed token, and ends every session
// of the account: whoever had access before, including an attacker, is logged out. The
// owner gets a notice email. A password that breaks the policy is rejected before the token
// is touched, so the user can try again with the same link. Every token problem is ErrInvalidToken.
func (s *Service) ConfirmPasswordReset(ctx context.Context, rawToken, newPassword string, ci ClientInfo) error {
	if err := s.checkPassword(newPassword); err != nil {
		return err
	}
	now := s.clock.Now()
	var u User
	err := s.atomic(ctx, func(ctx context.Context) error { // link used, password changed, sessions ended: all or nothing
		t, err := s.d.Tokens.Consume(ctx, PurposeResetPassword, secret.Hash(rawToken), now)
		switch {
		case errors.Is(err, ErrNotFound), errors.Is(err, ErrTokenUsed):
			return ErrInvalidToken
		case err != nil:
			return fmt.Errorf("auth: consume reset token: %w", err)
		case !now.Before(t.ExpiresAt):
			return ErrInvalidToken
		}
		u, err = s.d.Users.ByID(ctx, t.UserID)
		switch {
		case errors.Is(err, ErrNotFound):
			return ErrInvalidToken
		case err != nil:
			return fmt.Errorf("auth: load user: %w", err)
		case u.Status != StatusActive:
			return ErrInvalidToken
		}
		if err := s.setPassword(ctx, u, newPassword); err != nil {
			return err
		}
		if err := s.d.Sessions.RevokeUser(ctx, u.ID, "", now); err != nil {
			return fmt.Errorf("auth: revoke sessions after password reset: %w", err)
		}
		return nil
	})
	if errors.Is(err, ErrInvalidToken) {
		s.emit(ctx, EventResetFailed, ci, "", "", "bad_token")
		return ErrInvalidToken
	}
	if err != nil {
		return err
	}
	s.notify(ctx, u.Email, NoticePasswordChanged)
	s.emit(ctx, EventResetDone, ci, u.ID, "", "")
	return nil
}

// ChangePassword is for a logged-in user. It needs the current password (step-up), applies
// the policy to the new one, ends every other session of the account and keeps the one
// named by keepSessionID, and sends a notice email.
func (s *Service) ChangePassword(ctx context.Context, userID, keepSessionID, oldPassword, newPassword string, ci ClientInfo) error {
	if err := s.checkPassword(newPassword); err != nil {
		return err
	}
	if err := s.ConfirmPassword(ctx, userID, oldPassword, ci); err != nil {
		return err
	}
	var u User
	err := s.atomic(ctx, func(ctx context.Context) error {
		var err error
		if u, err = s.d.Users.ByID(ctx, userID); err != nil {
			return fmt.Errorf("auth: load user: %w", err)
		}
		if err := s.setPassword(ctx, u, newPassword); err != nil {
			return err
		}
		if err := s.d.Sessions.RevokeUser(ctx, u.ID, keepSessionID, s.clock.Now()); err != nil {
			return fmt.Errorf("auth: revoke other sessions: %w", err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	s.notify(ctx, u.Email, NoticePasswordChanged)
	s.emit(ctx, EventPasswordChanged, ci, u.ID, keepSessionID, "")
	return nil
}

// RequestEmailChange starts a change of the account's email address. It needs the current
// password (step-up) and sends a confirmation link to the NEW address; the account keeps
// using the old address until the link is used. If the new address already belongs to
// another account nothing is sent and nil is returned, so the answer does not reveal it.
func (s *Service) RequestEmailChange(ctx context.Context, userID, password, newEmail string, ci ClientInfo) error {
	newEmail, err := NormalizeEmail(newEmail)
	if err != nil {
		return err
	}
	if err := s.ConfirmPassword(ctx, userID, password, ci); err != nil {
		return err
	}
	if err := s.throttle(ctx, "emailchange", userID, ci); err != nil {
		return err
	}
	u, err := s.d.Users.ByID(ctx, userID)
	if err != nil {
		return fmt.Errorf("auth: load user: %w", err)
	}
	if newEmail == u.Email {
		return nil
	}
	if _, taken, err := s.lookup(ctx, newEmail); err != nil {
		return err
	} else if taken {
		s.log.InfoContext(ctx, "email change: address already in use", "event", "email_change_taken", "user_id", u.ID)
		return nil
	}
	if s.queueLink(ctx, PurposeChangeEmail, u.ID, newEmail, s.cfg.VerifyLifetime, "email_change_requested",
		func(raw string) error { return s.d.Mailer.SendEmailChange(ctx, newEmail, raw) }) {
		s.emit(ctx, EventEmailChangeRequested, ci, u.ID, "", "")
	}
	return nil
}

// ConfirmEmailChange completes the change with the token sent to the new address, and
// tells the old address about it. If someone else registered the new address in the
// meantime, the change fails with ErrInvalidToken. Every failure is ErrInvalidToken.
func (s *Service) ConfirmEmailChange(ctx context.Context, rawToken string, ci ClientInfo) error {
	now := s.clock.Now()
	var u User
	err := s.atomic(ctx, func(ctx context.Context) error {
		t, err := s.d.Tokens.Consume(ctx, PurposeChangeEmail, secret.Hash(rawToken), now)
		switch {
		case errors.Is(err, ErrNotFound), errors.Is(err, ErrTokenUsed):
			return ErrInvalidToken
		case err != nil:
			return fmt.Errorf("auth: consume email change token: %w", err)
		case !now.Before(t.ExpiresAt):
			return ErrInvalidToken
		}
		u, err = s.d.Users.ByID(ctx, t.UserID)
		switch {
		case errors.Is(err, ErrNotFound):
			return ErrInvalidToken
		case err != nil:
			return fmt.Errorf("auth: load user: %w", err)
		case u.Status != StatusActive:
			return ErrInvalidToken
		}
		switch err := s.d.Users.Update(ctx, u.ID, UserUpdate{Email: &t.Data}); {
		case errors.Is(err, ErrEmailTaken):
			return ErrInvalidToken
		case err != nil:
			return fmt.Errorf("auth: change email: %w", err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	s.notify(ctx, u.Email, NoticeEmailChanged) // the old address: the one a hijacker would not control
	s.emit(ctx, EventEmailChanged, ci, u.ID, "", "")
	return nil
}

// DeleteAccount deletes the account after a step-up password check. It is a soft delete:
// the account stops working at once and all sessions end; its email address is replaced by
// an unusable placeholder (so the address can register again and personal data is gone);
// the row stays until PurgeDeleted removes it after Config.DeletedRetention. The old
// address gets a notice.
func (s *Service) DeleteAccount(ctx context.Context, userID, password string, ci ClientInfo) error {
	if err := s.ConfirmPassword(ctx, userID, password, ci); err != nil {
		return err
	}
	now := s.clock.Now()
	var u User
	err := s.atomic(ctx, func(ctx context.Context) error {
		var err error
		if u, err = s.d.Users.ByID(ctx, userID); err != nil {
			return fmt.Errorf("auth: load user: %w", err)
		}
		deleted, placeholder, noLogin := StatusDeleted, "deleted-"+u.ID+"@deleted.invalid", "!"
		err = s.d.Users.Update(ctx, u.ID, UserUpdate{Status: &deleted, DeletedAt: &now, Email: &placeholder, PasswordHash: &noLogin})
		if err != nil {
			return fmt.Errorf("auth: delete account: %w", err)
		}
		if err := s.d.Sessions.RevokeUser(ctx, u.ID, "", now); err != nil {
			return fmt.Errorf("auth: revoke sessions of deleted account: %w", err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	s.notify(ctx, u.Email, NoticeAccountDeleted)
	s.emit(ctx, EventAccountDeleted, ci, u.ID, "", "")
	return nil
}

// LogoutEverywhere ends every session of the user, on every device.
func (s *Service) LogoutEverywhere(ctx context.Context, userID string, ci ClientInfo) error {
	if err := s.d.Sessions.RevokeUser(ctx, userID, "", s.clock.Now()); err != nil {
		return fmt.Errorf("auth: revoke sessions: %w", err)
	}
	s.emit(ctx, EventLogoutAll, ci, userID, "", "")
	return nil
}

// PurgeDeleted is the cleanup job: it removes accounts deleted longer ago than
// Config.DeletedRetention and returns how many. Run it on a schedule. It needs an
// AccountPurger, given with WithPurger.
func (s *Service) PurgeDeleted(ctx context.Context) (int, error) {
	if s.purger == nil {
		return 0, errors.New("auth: PurgeDeleted needs an AccountPurger (see WithPurger)")
	}
	n, err := s.purger.PurgeDeleted(ctx, s.clock.Now().Add(-s.cfg.DeletedRetention))
	if err != nil {
		return 0, fmt.Errorf("auth: purge deleted accounts: %w", err)
	}
	s.log.InfoContext(ctx, "deleted accounts purged", "event", "accounts_purged", "count", n)
	return n, nil
}

// --- helpers

func (s *Service) checkPassword(pw string) error {
	if err := s.cfg.PasswordPolicy.Validate(pw); err != nil {
		return fmt.Errorf("auth: password rejected: %w", err)
	}
	return nil
}

// setPassword hashes and stores a new password.
func (s *Service) setPassword(ctx context.Context, u User, pw string) error {
	h, err := s.d.Hasher.Hash(pw)
	if err != nil {
		return fmt.Errorf("auth: hash password: %w", err)
	}
	if err := s.d.Users.Update(ctx, u.ID, UserUpdate{PasswordHash: &h}); err != nil {
		return fmt.Errorf("auth: store password: %w", err)
	}
	return nil
}

// throttle limits requests that an anonymous caller can make for free (resend, reset): each
// request counts, per address and per IP, whether or not the address exists.
func (s *Service) throttle(ctx context.Context, scope, subject string, ci ClientInfo) error {
	keys := []string{scope + ":ip:" + orUnknown(ci.IP), scope + ":acct:" + subject}
	if err := s.checkLimit(ctx, ci, keys...); err != nil {
		return err
	}
	for _, k := range keys {
		if err := s.d.Limiter.Fail(ctx, k); err != nil {
			s.log.ErrorContext(ctx, "could not count request", "scope", scope, "error", err)
		}
	}
	return nil
}

// lookup finds a user by normalized email; ok is false when there is none.
func (s *Service) lookup(ctx context.Context, email string) (u User, ok bool, err error) {
	u, err = s.d.Users.ByEmail(ctx, email)
	switch {
	case errors.Is(err, ErrNotFound):
		return User{}, false, nil
	case err != nil:
		return User{}, false, fmt.Errorf("auth: load user: %w", err)
	}
	return u, true, nil
}

// newLink stores a new single-use token and returns its raw value.
func (s *Service) newLink(ctx context.Context, p Purpose, userID, data string, ttl time.Duration) (string, error) {
	raw, hash := secret.Token()
	err := s.d.Tokens.Put(ctx, OneTimeToken{Hash: hash, Purpose: p, UserID: userID, Data: data, ExpiresAt: s.clock.Now().Add(ttl)})
	return raw, err
}

// queueLink stores a new token and hands the raw value to send, and reports whether the
// email was queued. A failure is logged and swallowed: reporting it would tell the caller
// that the address had an account.
func (s *Service) queueLink(ctx context.Context, p Purpose, userID, data string, ttl time.Duration, event string, send func(raw string) error) bool {
	raw, err := s.newLink(ctx, p, userID, data, ttl)
	if err == nil {
		err = send(raw)
	}
	if err != nil {
		s.log.ErrorContext(ctx, "link email not queued", "event", event+"_mail_failed", "user_id", userID, "error", err)
		return false
	}
	return true
}

// notify sends a courtesy notice. It never fails the operation that triggered it.
func (s *Service) notify(ctx context.Context, to string, n Notice) {
	if err := s.d.Mailer.SendNotice(ctx, to, n); err != nil {
		s.log.ErrorContext(ctx, "notice email not queued", "notice", string(n), "error", err)
	}
}
