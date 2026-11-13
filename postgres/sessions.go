package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	auth "github.com/Aniket-Rathour/auth-module"
)

// Sessions implements auth.SessionStore.
type Sessions struct{ db }

func (s *Sessions) Create(ctx context.Context, x auth.Session) error {
	_, err := s.q(ctx).Exec(ctx,
		`INSERT INTO sessions (id, user_id, family_id, device, ip, user_agent, created_at, expires_at, revoked_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		x.ID, x.UserID, x.FamilyID, x.Device, x.IP, x.UserAgent, x.CreatedAt, x.ExpiresAt, x.RevokedAt)
	if err != nil {
		return fmt.Errorf("postgres: create session: %w", err)
	}
	return nil
}

func (s *Sessions) ByID(ctx context.Context, id string) (auth.Session, error) {
	var x auth.Session
	err := s.q(ctx).QueryRow(ctx,
		`SELECT id, user_id, family_id, device, ip, user_agent, created_at, expires_at, revoked_at FROM sessions WHERE id = $1`, id).
		Scan(&x.ID, &x.UserID, &x.FamilyID, &x.Device, &x.IP, &x.UserAgent, &x.CreatedAt, &x.ExpiresAt, &x.RevokedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return auth.Session{}, auth.ErrNotFound
	}
	if err != nil {
		return auth.Session{}, fmt.Errorf("postgres: read session: %w", err)
	}
	x.CreatedAt, x.ExpiresAt, x.RevokedAt = utc(x.CreatedAt), utc(x.ExpiresAt), utcPtr(x.RevokedAt)
	return x, nil
}

// Revoke ends a session. Revoking twice keeps the first time. An unknown session is auth.ErrNotFound.
func (s *Sessions) Revoke(ctx context.Context, id string, at time.Time) error {
	tag, err := s.q(ctx).Exec(ctx, `UPDATE sessions SET revoked_at = COALESCE(revoked_at, $2) WHERE id = $1`, id, at)
	if err != nil {
		return fmt.Errorf("postgres: revoke session: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return auth.ErrNotFound
	}
	return nil
}

func (s *Sessions) RevokeFamily(ctx context.Context, familyID string, at time.Time) error {
	if _, err := s.q(ctx).Exec(ctx, `UPDATE sessions SET revoked_at = $2 WHERE family_id = $1 AND revoked_at IS NULL`, familyID, at); err != nil {
		return fmt.Errorf("postgres: revoke session family: %w", err)
	}
	return nil
}

func (s *Sessions) RevokeUser(ctx context.Context, userID, exceptID string, at time.Time) error {
	if _, err := s.q(ctx).Exec(ctx, `UPDATE sessions SET revoked_at = $3 WHERE user_id = $1 AND id <> $2 AND revoked_at IS NULL`, userID, exceptID, at); err != nil {
		return fmt.Errorf("postgres: revoke user sessions: %w", err)
	}
	return nil
}
