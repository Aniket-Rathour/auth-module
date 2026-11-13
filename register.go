package auth

import (
	"context"
	"errors"
	"fmt"

	"github.com/Aniket-Rathour/auth-module/internal/secret"
)

// Register creates an unverified account and queues a verification email.
//
// It returns nil both for a new address and for one that already has an account, and
// does the same expensive work in both cases (the password is hashed either way), so the
// caller cannot tell the two apart by the answer or, roughly, by the time. Problems with
// the input itself (bad email format, password outside the policy) are returned:
// they say nothing about who has an account. Show the user a neutral message such as
// "if this address can be registered, we sent a link".
//
// If the verification email cannot be queued, the failure is logged and Register still
// returns nil, because returning it would reveal that the address was new. The user can
// request a new link later.
func (s *Service) Register(ctx context.Context, email, pw string, ci ClientInfo) error {
	email, err := NormalizeEmail(email)
	if err != nil {
		return err
	}
	if err := s.cfg.PasswordPolicy.Validate(pw); err != nil {
		return fmt.Errorf("auth: password rejected: %w", err)
	}
	hash, err := s.d.Hasher.Hash(pw) // done before looking at the store, so both paths pay for it
	if err != nil {
		return fmt.Errorf("auth: hash password: %w", err)
	}

	now := s.clock.Now()
	u := User{ID: secret.ID(), Email: email, PasswordHash: hash, Status: StatusUnverified, CreatedAt: now}
	var raw string
	err = s.atomic(ctx, func(ctx context.Context) error { // the account and its verification token exist together
		if err := s.d.Users.Create(ctx, u); err != nil {
			return err
		}
		var err error
		raw, err = s.newLink(ctx, PurposeVerifyEmail, u.ID, "", s.cfg.VerifyLifetime)
		return err
	})
	switch {
	case errors.Is(err, ErrEmailTaken):
		s.emit(ctx, EventRegisterDuplicate, ci, "", "", "")
		return nil
	case err != nil:
		return fmt.Errorf("auth: create user: %w", err)
	}

	if err := s.d.Mailer.SendVerification(ctx, email, raw); err != nil {
		s.log.ErrorContext(ctx, "link email not queued", "event", "register_mail_failed", "user_id", u.ID, "error", err)
	}
	s.emit(ctx, EventRegisterOK, ci, u.ID, "", "")
	return nil
}

// VerifyEmail activates the account that the token was sent to. The token works once and
// expires after Config.VerifyLifetime. Every failure is ErrInvalidToken.
func (s *Service) VerifyEmail(ctx context.Context, rawToken string, ci ClientInfo) error {
	now := s.clock.Now()
	var activated string
	err := s.atomic(ctx, func(ctx context.Context) error {
		t, err := s.d.Tokens.Consume(ctx, PurposeVerifyEmail, secret.Hash(rawToken), now)
		switch {
		case errors.Is(err, ErrNotFound), errors.Is(err, ErrTokenUsed):
			return ErrInvalidToken
		case err != nil:
			return fmt.Errorf("auth: consume verification token: %w", err)
		case !now.Before(t.ExpiresAt):
			return ErrInvalidToken
		}
		u, err := s.d.Users.ByID(ctx, t.UserID)
		if err != nil {
			return fmt.Errorf("auth: load user: %w", err)
		}
		if u.Status != StatusUnverified { // never reactivate a locked or deleted account by link
			return nil
		}
		active := StatusActive
		if err := s.d.Users.Update(ctx, u.ID, UserUpdate{Status: &active}); err != nil {
			return fmt.Errorf("auth: activate user: %w", err)
		}
		activated = u.ID
		return nil
	})
	if err != nil {
		return err
	}
	if activated != "" {
		s.emit(ctx, EventEmailVerified, ci, activated, "", "")
	}
	return nil
}
