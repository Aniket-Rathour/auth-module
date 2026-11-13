package auth

import (
	"context"
	"errors"
	"log/slog"
	"time"
)

// EventType names a security-relevant thing that happened. The names are stable: dashboards,
// alerts and metrics are built on them.
type EventType string

const (
	EventRegisterOK        EventType = "register_ok"
	EventRegisterDuplicate EventType = "register_duplicate" // an address that already has an account tried to register
	EventVerificationSent  EventType = "verification_sent"
	EventEmailVerified     EventType = "email_verified"

	EventLoginOK      EventType = "login_ok"
	EventLoginFailed  EventType = "login_failed" // Reason says why: wrong_password, unknown_user, invalid_email, status_...
	EventRateLimited  EventType = "rate_limited" // Reason is the scope: login, stepup, resend, reset, emailchange
	EventStepUpFailed EventType = "stepup_failed"

	EventRefreshReuse EventType = "refresh_reuse" // a used refresh token came back: the session was revoked
	EventLogout       EventType = "logout"
	EventLogoutAll    EventType = "logout_all"

	EventResetRequested EventType = "reset_requested" // only when a reset email was really queued
	EventResetFailed    EventType = "reset_failed"
	EventResetDone      EventType = "reset_done"

	EventPasswordChanged      EventType = "password_changed"
	EventEmailChangeRequested EventType = "email_change_requested"
	EventEmailChanged         EventType = "email_changed"
	EventAccountDeleted       EventType = "account_deleted"

	// Reserved for the parts of the system that own them: MFA enrolment (phase 10) and the
	// host application's role management, which reports through Service.RecordEvent.
	EventMFAChanged  EventType = "mfa_changed"
	EventRoleChanged EventType = "role_changed"
)

// Event is one audit record. It never holds secrets: no passwords, tokens, hashes or email
// addresses. Reason is a short fixed code, not free text, so nothing sensitive can sneak in.
type Event struct {
	Time      time.Time // UTC
	Type      EventType
	UserID    string // empty when not known (an unknown account, a bad token)
	SessionID string
	IP        string
	UserAgent string
	Reason    string
}

// Auditor receives every event. Implement it to write an audit table, ship to a log
// pipeline or count metrics (package metrics does). Record must not block for long. An
// error is logged and never fails the operation that caused the event.
type Auditor interface {
	Record(ctx context.Context, e Event) error
}

// MultiAuditor sends every event to each of the auditors, and reports all their errors.
func MultiAuditor(as ...Auditor) Auditor { return multi(as) }

type multi []Auditor

func (m multi) Record(ctx context.Context, e Event) error {
	var errs []error
	for _, a := range m {
		if err := a.Record(ctx, e); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// WithAuditor sets where audit events go. Events are always written to the logger as well.
func WithAuditor(a Auditor) Option {
	return func(s *Service) { s.auditor = a }
}

// RecordEvent lets the host application put its own events (a role change by an admin, for
// example) through the same pipeline: time stamped, logged, audited, counted. Zero Time is filled in.
func (s *Service) RecordEvent(ctx context.Context, e Event) {
	if e.Time.IsZero() {
		e.Time = s.clock.Now()
	}
	e.Time = e.Time.UTC()
	level := slog.LevelInfo
	if e.Type == EventRefreshReuse {
		level = slog.LevelError
	} else if e.Type == EventLoginFailed || e.Type == EventRateLimited || e.Type == EventStepUpFailed || e.Type == EventResetFailed {
		level = slog.LevelWarn
	}
	s.log.LogAttrs(ctx, level, string(e.Type), eventAttrs(e)...)
	if s.auditor != nil {
		if err := s.auditor.Record(ctx, e); err != nil {
			s.log.ErrorContext(ctx, "audit event not recorded", "event", string(e.Type), "error", err)
		}
	}
}

// emit records an event about the current caller.
func (s *Service) emit(ctx context.Context, typ EventType, ci ClientInfo, userID, sessionID, reason string) {
	s.RecordEvent(ctx, Event{Type: typ, UserID: userID, SessionID: sessionID, IP: ci.IP, UserAgent: ci.UserAgent, Reason: reason})
}

// eventAttrs are the log fields of an event. Empty ones are left out; the user agent stays in the audit record only.
func eventAttrs(e Event) []slog.Attr {
	attrs := []slog.Attr{slog.String("event", string(e.Type))}
	for _, kv := range [][2]string{{"user_id", e.UserID}, {"session_id", e.SessionID}, {"ip", e.IP}, {"reason", e.Reason}} {
		if kv[1] != "" {
			attrs = append(attrs, slog.String(kv[0], kv[1]))
		}
	}
	return attrs
}
