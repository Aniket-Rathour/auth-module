package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	auth "github.com/Aniket-Rathour/auth-module"
)

// Users implements auth.UserStore and auth.AccountPurger.
type Users struct{ db }

const userSelect = `
SELECT u.id, u.email, u.password_hash, u.status, u.mfa_enabled, u.created_at, u.deleted_at,
       COALESCE(array_agg(ur.role ORDER BY ur.role) FILTER (WHERE ur.role IS NOT NULL), '{}')
FROM users u LEFT JOIN user_roles ur ON ur.user_id = u.id`

func scanUser(row pgx.Row) (auth.User, error) {
	var (
		u      auth.User
		status string
		del    *time.Time
		roles  []string
	)
	err := row.Scan(&u.ID, &u.Email, &u.PasswordHash, &status, &u.MFAEnabled, &u.CreatedAt, &del, &roles)
	if errors.Is(err, pgx.ErrNoRows) {
		return auth.User{}, auth.ErrNotFound
	}
	if err != nil {
		return auth.User{}, fmt.Errorf("postgres: read user: %w", err)
	}
	u.Status, u.CreatedAt, u.DeletedAt, u.Roles = auth.Status(status), utc(u.CreatedAt), utcPtr(del), roles
	return u, nil
}

// Create inserts a user. A second account for one email is auth.ErrEmailTaken.
func (s *Users) Create(ctx context.Context, u auth.User) error {
	_, err := s.q(ctx).Exec(ctx,
		`INSERT INTO users (id, email, password_hash, status, mfa_enabled, created_at, deleted_at) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		u.ID, u.Email, u.PasswordHash, string(u.Status), u.MFAEnabled, u.CreatedAt, u.DeletedAt)
	if code, constraint := pgCode(err); code == codeUniqueViolation && constraint == emailConstraint {
		return auth.ErrEmailTaken
	}
	if err != nil {
		return fmt.Errorf("postgres: create user: %w", err)
	}
	return nil
}

func (s *Users) ByEmail(ctx context.Context, email string) (auth.User, error) {
	return scanUser(s.q(ctx).QueryRow(ctx, userSelect+` WHERE u.email = $1 GROUP BY u.id`, email))
}

func (s *Users) ByID(ctx context.Context, id string) (auth.User, error) {
	return scanUser(s.q(ctx).QueryRow(ctx, userSelect+` WHERE u.id = $1 GROUP BY u.id`, id))
}

// Update applies the non-nil fields in one statement: all of them or none.
func (s *Users) Update(ctx context.Context, id string, up auth.UserUpdate) error {
	var status *string
	if up.Status != nil {
		st := string(*up.Status)
		status = &st
	}
	tag, err := s.q(ctx).Exec(ctx,
		`UPDATE users SET email = COALESCE($2, email), password_hash = COALESCE($3, password_hash),
		                  status = COALESCE($4, status), deleted_at = COALESCE($5, deleted_at)
		 WHERE id = $1`, id, up.Email, up.PasswordHash, status, up.DeletedAt)
	if code, constraint := pgCode(err); code == codeUniqueViolation && constraint == emailConstraint {
		return auth.ErrEmailTaken
	}
	if err != nil {
		return fmt.Errorf("postgres: update user: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return auth.ErrNotFound
	}
	return nil
}

// PurgeDeleted removes accounts deleted before the cutoff. Foreign keys remove their sessions
// and tokens with them; the audit trail stays.
func (s *Users) PurgeDeleted(ctx context.Context, before time.Time) (int, error) {
	tag, err := s.q(ctx).Exec(ctx, `DELETE FROM users WHERE status = 'deleted' AND deleted_at < $1`, before)
	if err != nil {
		return 0, fmt.Errorf("postgres: purge deleted users: %w", err)
	}
	return int(tag.RowsAffected()), nil
}

// GrantRole gives a user a role, creating the role name if it is new. Granting twice is fine.
// Report the change with auth.Service.RecordEvent (auth.EventRoleChanged) so it is audited.
func (s *Users) GrantRole(ctx context.Context, userID, role string) error {
	return s.InTx(ctx, func(ctx context.Context) error {
		if _, err := s.q(ctx).Exec(ctx, `INSERT INTO roles (name) VALUES ($1) ON CONFLICT DO NOTHING`, role); err != nil {
			return fmt.Errorf("postgres: create role: %w", err)
		}
		tag, err := s.q(ctx).Exec(ctx, `INSERT INTO user_roles (user_id, role) SELECT id, $2 FROM users WHERE id = $1 ON CONFLICT DO NOTHING`, userID, role)
		if err != nil {
			return fmt.Errorf("postgres: grant role: %w", err)
		}
		if tag.RowsAffected() == 0 {
			var exists bool
			if err := s.q(ctx).QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE id = $1)`, userID).Scan(&exists); err != nil {
				return fmt.Errorf("postgres: grant role: %w", err)
			}
			if !exists {
				return auth.ErrNotFound
			}
		}
		return nil
	})
}

// RevokeRole takes a role away from a user. Revoking a role they do not have is fine.
func (s *Users) RevokeRole(ctx context.Context, userID, role string) error {
	if _, err := s.q(ctx).Exec(ctx, `DELETE FROM user_roles WHERE user_id = $1 AND role = $2`, userID, role); err != nil {
		return fmt.Errorf("postgres: revoke role: %w", err)
	}
	return nil
}

// InTx lets Users run a short unit of its own with the same transaction rules as Tx.
func (s *Users) InTx(ctx context.Context, fn func(ctx context.Context) error) error {
	return (&Tx{s.db}).InTx(ctx, fn)
}
