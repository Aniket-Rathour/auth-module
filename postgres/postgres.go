// Package postgres implements the store ports of package auth on PostgreSQL with pgx, and
// carries the schema as golang-migrate migrations.
//
//	pool, _ := pgxpool.New(ctx, url)
//	if err := postgres.Migrate(url); err != nil { ... }
//	st := postgres.New(pool)
//	svc, _ := auth.New(auth.Deps{Users: st.Users, Sessions: st.Sessions, Refresh: st.Refresh, Tokens: st.Tokens, ...},
//	    cfg, auth.WithTransactor(st.Tx), auth.WithPurger(st.Users), auth.WithAuditor(st.Audit))
//
// Rules that make it safe:
//   - Every query is parameterised. No SQL is built from input.
//   - Single-use tokens are consumed with one UPDATE ... WHERE used_at IS NULL RETURNING, so of
//     any number of concurrent requests exactly one wins.
//   - Uniqueness (one account per email) is a constraint, not a check-then-insert.
//   - Tx.InTx gives the core real transactions for multi-step operations. Stores pick the
//     transaction out of the context, so the same code runs inside and outside one.
//   - Errors from the database are mapped to the core's sentinel errors or wrapped; SQL text
//     and driver details never reach the caller's response (the core and httpapi never forward them).
package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	auth "github.com/Aniket-Rathour/auth-module"
)

// Stores is every store, sharing one connection pool.
type Stores struct {
	Users    *Users
	Sessions *Sessions
	Refresh  *RefreshTokens
	Tokens   *Tokens
	Audit    *Audit
	Tx       *Tx
	pool     *pgxpool.Pool
}

// New returns the stores for pool. The schema must already be migrated (see Migrate).
func New(pool *pgxpool.Pool) *Stores {
	d := db{pool}
	return &Stores{Users: &Users{d}, Sessions: &Sessions{d}, Refresh: &RefreshTokens{d}, Tokens: &Tokens{d}, Audit: &Audit{d}, Tx: &Tx{d}, pool: pool}
}

// Ping checks the database is reachable (for a readiness probe).
func (s *Stores) Ping(ctx context.Context) error { return s.pool.Ping(ctx) }

type db struct{ pool *pgxpool.Pool }

type txKey struct{}

// queryer is what a pool and a transaction have in common.
type queryer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// q returns the transaction carried by ctx, or the pool.
func (d db) q(ctx context.Context) queryer {
	if tx, ok := ctx.Value(txKey{}).(pgx.Tx); ok {
		return tx
	}
	return d.pool
}

// Tx implements auth.Transactor.
type Tx struct{ db }

// InTx runs fn in a transaction (READ COMMITTED), committing if it returns nil and rolling back
// if it returns an error or panics. Nested calls join the outer transaction.
func (t *Tx) InTx(ctx context.Context, fn func(ctx context.Context) error) (err error) {
	if _, ok := ctx.Value(txKey{}).(pgx.Tx); ok {
		return fn(ctx)
	}
	tx, err := t.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("postgres: begin: %w", err)
	}
	defer func() {
		if p := recover(); p != nil {
			_ = tx.Rollback(context.WithoutCancel(ctx))
			panic(p)
		}
	}()
	if err := fn(context.WithValue(ctx, txKey{}, tx)); err != nil {
		_ = tx.Rollback(context.WithoutCancel(ctx))
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("postgres: commit: %w", err)
	}
	return nil
}

func utc(t time.Time) time.Time { return t.UTC() }

func utcPtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}

// pgCode returns the SQLSTATE and constraint name of a database error.
func pgCode(err error) (code, constraint string) {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		return pe.Code, pe.ConstraintName
	}
	return "", ""
}

const (
	codeUniqueViolation = "23505"
	emailConstraint     = "users_email_key"
)

var (
	_ auth.UserStore     = (*Users)(nil)
	_ auth.AccountPurger = (*Users)(nil)
	_ auth.SessionStore  = (*Sessions)(nil)
	_ auth.RefreshStore  = (*RefreshTokens)(nil)
	_ auth.TokenStore    = (*Tokens)(nil)
	_ auth.Auditor       = (*Audit)(nil)
	_ auth.Transactor    = (*Tx)(nil)
)

// Cleaned counts what Cleanup removed.
type Cleaned struct{ OneTimeTokens, Sessions int }

// Cleanup is the retention job for short-lived rows: it deletes one-time tokens that expired
// before the cutoff, and sessions that ended (expired or were revoked) before it, together with
// their refresh tokens. Run it on a schedule with a cutoff a few days back, so recent
// evidence for incident response is kept.
func (s *Stores) Cleanup(ctx context.Context, before time.Time) (Cleaned, error) {
	var c Cleaned
	err := s.Tx.InTx(ctx, func(ctx context.Context) error {
		q := s.Tx.q(ctx)
		t1, err := q.Exec(ctx, `DELETE FROM one_time_tokens WHERE expires_at < $1`, before)
		if err != nil {
			return fmt.Errorf("postgres: clean tokens: %w", err)
		}
		t2, err := q.Exec(ctx, `DELETE FROM sessions WHERE expires_at < $1 OR revoked_at < $1`, before)
		if err != nil {
			return fmt.Errorf("postgres: clean sessions: %w", err)
		}
		c = Cleaned{OneTimeTokens: int(t1.RowsAffected()), Sessions: int(t2.RowsAffected())}
		return nil
	})
	return c, err
}
