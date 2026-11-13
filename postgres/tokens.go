package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	auth "github.com/Aniket-Rathour/auth-module"
)

// RefreshTokens implements auth.RefreshStore.
type RefreshTokens struct{ db }

func (s *RefreshTokens) Insert(ctx context.Context, t auth.RefreshToken) error {
	_, err := s.q(ctx).Exec(ctx,
		`INSERT INTO refresh_tokens (hash, session_id, family_id, user_id, created_at, expires_at, used_at) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		t.Hash, t.SessionID, t.FamilyID, t.UserID, t.CreatedAt, t.ExpiresAt, t.UsedAt)
	if err != nil {
		return fmt.Errorf("postgres: insert refresh token: %w", err)
	}
	return nil
}

const refreshCols = `hash, session_id, family_id, user_id, created_at, expires_at, used_at`

func scanRefresh(row pgx.Row) (auth.RefreshToken, error) {
	var t auth.RefreshToken
	if err := row.Scan(&t.Hash, &t.SessionID, &t.FamilyID, &t.UserID, &t.CreatedAt, &t.ExpiresAt, &t.UsedAt); err != nil {
		return auth.RefreshToken{}, err
	}
	t.CreatedAt, t.ExpiresAt, t.UsedAt = utc(t.CreatedAt), utc(t.ExpiresAt), utcPtr(t.UsedAt)
	return t, nil
}

// Consume marks the token used with a single UPDATE ... WHERE used_at IS NULL, so when many
// requests present the same token at once, exactly one gets it. The others get the stored
// token and auth.ErrTokenUsed.
func (s *RefreshTokens) Consume(ctx context.Context, hash string, at time.Time) (auth.RefreshToken, error) {
	t, err := scanRefresh(s.q(ctx).QueryRow(ctx,
		`UPDATE refresh_tokens SET used_at = $2 WHERE hash = $1 AND used_at IS NULL RETURNING `+refreshCols, hash, at))
	if err == nil {
		return t, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return auth.RefreshToken{}, fmt.Errorf("postgres: consume refresh token: %w", err)
	}
	t, err = scanRefresh(s.q(ctx).QueryRow(ctx, `SELECT `+refreshCols+` FROM refresh_tokens WHERE hash = $1`, hash))
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return auth.RefreshToken{}, auth.ErrNotFound
	case err != nil:
		return auth.RefreshToken{}, fmt.Errorf("postgres: read refresh token: %w", err)
	}
	return t, auth.ErrTokenUsed
}

// Tokens implements auth.TokenStore.
type Tokens struct{ db }

func (s *Tokens) Put(ctx context.Context, t auth.OneTimeToken) error {
	_, err := s.q(ctx).Exec(ctx,
		`INSERT INTO one_time_tokens (hash, purpose, user_id, data, expires_at) VALUES ($1,$2,$3,$4,$5)`,
		t.Hash, string(t.Purpose), t.UserID, t.Data, t.ExpiresAt)
	if err != nil {
		return fmt.Errorf("postgres: store token: %w", err)
	}
	return nil
}

func scanToken(row pgx.Row) (auth.OneTimeToken, error) {
	var (
		t       auth.OneTimeToken
		purpose string
	)
	if err := row.Scan(&t.Hash, &purpose, &t.UserID, &t.Data, &t.ExpiresAt); err != nil {
		return auth.OneTimeToken{}, err
	}
	t.Purpose, t.ExpiresAt = auth.Purpose(purpose), utc(t.ExpiresAt)
	return t, nil
}

// Consume has the same single-winner rule as RefreshTokens.Consume. A token of another
// purpose is auth.ErrNotFound and is not used up by the attempt.
func (s *Tokens) Consume(ctx context.Context, purpose auth.Purpose, hash string, at time.Time) (auth.OneTimeToken, error) {
	t, err := scanToken(s.q(ctx).QueryRow(ctx,
		`UPDATE one_time_tokens SET used_at = $3 WHERE hash = $1 AND purpose = $2 AND used_at IS NULL RETURNING hash, purpose, user_id, data, expires_at`,
		hash, string(purpose), at))
	if err == nil {
		return t, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return auth.OneTimeToken{}, fmt.Errorf("postgres: consume token: %w", err)
	}
	t, err = scanToken(s.q(ctx).QueryRow(ctx, `SELECT hash, purpose, user_id, data, expires_at FROM one_time_tokens WHERE hash = $1 AND purpose = $2`, hash, string(purpose)))
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return auth.OneTimeToken{}, auth.ErrNotFound
	case err != nil:
		return auth.OneTimeToken{}, fmt.Errorf("postgres: read token: %w", err)
	}
	return t, auth.ErrTokenUsed
}
