package postgres

import (
	"context"
	"fmt"
	"time"

	auth "github.com/Aniket-Rathour/auth-module"
)

// Audit implements auth.Auditor: every event becomes one append-only row.
type Audit struct{ db }

// Record stores the event. Time is kept in UTC.
func (a *Audit) Record(ctx context.Context, e auth.Event) error {
	_, err := a.q(ctx).Exec(ctx,
		`INSERT INTO audit_events (time, type, user_id, session_id, ip, user_agent, reason) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		e.Time.UTC(), string(e.Type), e.UserID, e.SessionID, e.IP, e.UserAgent, e.Reason)
	if err != nil {
		return fmt.Errorf("postgres: record audit event: %w", err)
	}
	return nil
}

// ByUser returns the most recent events of one user, newest first.
func (a *Audit) ByUser(ctx context.Context, userID string, limit int) ([]auth.Event, error) {
	return a.query(ctx, `WHERE user_id = $1 ORDER BY time DESC, id DESC LIMIT $2`, userID, limit)
}

// Recent returns the most recent events of all users, newest first.
func (a *Audit) Recent(ctx context.Context, limit int) ([]auth.Event, error) {
	return a.query(ctx, `ORDER BY time DESC, id DESC LIMIT $1`, limit)
}

func (a *Audit) query(ctx context.Context, tail string, args ...any) ([]auth.Event, error) {
	rows, err := a.q(ctx).Query(ctx, `SELECT time, type, user_id, session_id, ip, user_agent, reason FROM audit_events `+tail, args...)
	if err != nil {
		return nil, fmt.Errorf("postgres: read audit events: %w", err)
	}
	defer rows.Close()
	var out []auth.Event
	for rows.Next() {
		var (
			e   auth.Event
			typ string
		)
		if err := rows.Scan(&e.Time, &typ, &e.UserID, &e.SessionID, &e.IP, &e.UserAgent, &e.Reason); err != nil {
			return nil, fmt.Errorf("postgres: read audit event: %w", err)
		}
		e.Type, e.Time = auth.EventType(typ), e.Time.UTC()
		out = append(out, e)
	}
	return out, rows.Err()
}

// DeleteBefore removes audit events older than the cutoff (a retention job) and returns how many.
func (a *Audit) DeleteBefore(ctx context.Context, cutoff time.Time) (int, error) {
	tag, err := a.q(ctx).Exec(ctx, `DELETE FROM audit_events WHERE time < $1`, cutoff)
	if err != nil {
		return 0, fmt.Errorf("postgres: delete old audit events: %w", err)
	}
	return int(tag.RowsAffected()), nil
}
