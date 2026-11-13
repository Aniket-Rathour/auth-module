package metrics

import (
	"context"
	"regexp"

	auth "github.com/Aniket-Rathour/auth-module"
)

// Auditor is an auth.Auditor that counts events. Combine it with a storing auditor using auth.MultiAuditor.
type Auditor struct {
	events, login, failures, reuse, resets, limited *Counter
}

// NewAuditor registers the auth counters in reg.
func NewAuditor(reg *Registry) *Auditor {
	return &Auditor{
		events:   reg.Counter("auth_events_total", "Audit events by type.", "type"),
		login:    reg.Counter("auth_login_total", "Login attempts by result (ok or failed).", "result"),
		failures: reg.Counter("auth_login_failures_total", "Failed logins by reason.", "reason"),
		reuse:    reg.Counter("auth_refresh_reuse_total", "Refresh tokens presented a second time; the session was revoked."),
		resets:   reg.Counter("auth_reset_emails_total", "Password reset emails queued."),
		limited:  reg.Counter("auth_rate_limited_total", "Requests refused by the rate limiter, by scope.", "scope"),
	}
}

var safeLabel = regexp.MustCompile(`^[a-z0-9_]{1,32}$`)

// label keeps arbitrary text out of metric labels: only short snake_case codes pass.
func label(s string) string {
	if safeLabel.MatchString(s) {
		return s
	}
	return "other"
}

// Record counts the event.
func (a *Auditor) Record(_ context.Context, e auth.Event) error {
	a.events.Inc(label(string(e.Type)))
	switch e.Type {
	case auth.EventLoginOK:
		a.login.Inc("ok")
	case auth.EventLoginFailed:
		a.login.Inc("failed")
		a.failures.Inc(label(e.Reason))
	case auth.EventRefreshReuse:
		a.reuse.Inc()
	case auth.EventResetRequested:
		a.resets.Inc()
	case auth.EventRateLimited:
		a.limited.Inc(label(e.Reason))
	}
	return nil
}

var _ auth.Auditor = (*Auditor)(nil)
