package auth

import (
	"errors"
	"fmt"
	"time"

	"github.com/Aniket-Rathour/auth-module/password"
)

// Config holds the settings of the core. Access token lifetime, issuer and audience
// belong to token.Config, next to the keys they go with.
type Config struct {
	PasswordPolicy  password.Policy
	RefreshLifetime time.Duration // how long one refresh token lives; each use issues a fresh one (sliding)
	SessionLifetime time.Duration // absolute cap: a session ends this long after login, however active
	VerifyLifetime  time.Duration // how long an email verification or email change link works
	ResetLifetime   time.Duration // how long a password reset link works
	// DeletedRetention is how long a deleted account row is kept before PurgeDeleted may remove it.
	DeletedRetention time.Duration
}

// DefaultConfig returns safe defaults: 12 to 128 character passwords, refresh tokens
// good for 7 days of inactivity, sessions capped at 30 days, verification links good for 24 hours.
func DefaultConfig() Config {
	return Config{
		PasswordPolicy:   password.DefaultPolicy,
		RefreshLifetime:  7 * 24 * time.Hour,
		SessionLifetime:  30 * 24 * time.Hour,
		VerifyLifetime:   24 * time.Hour,
		ResetLifetime:    30 * time.Minute,
		DeletedRetention: 30 * 24 * time.Hour,
	}
}

// Validate refuses settings that would weaken the system and says what is wrong with each.
func (c Config) Validate() error {
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf("auth: config: "+format, a...)) }

	if c.PasswordPolicy.MinLen < 12 {
		bad("PasswordPolicy.MinLen is %d; the minimum allowed is 12", c.PasswordPolicy.MinLen)
	}
	if c.PasswordPolicy.MaxLen < 64 || c.PasswordPolicy.MaxLen > 256 {
		bad("PasswordPolicy.MaxLen is %d; it must be between 64 and 256", c.PasswordPolicy.MaxLen)
	}
	if c.RefreshLifetime < time.Hour || c.RefreshLifetime > 90*24*time.Hour {
		bad("RefreshLifetime is %s; it must be between 1h and 90 days", c.RefreshLifetime)
	}
	if c.SessionLifetime < c.RefreshLifetime || c.SessionLifetime > 365*24*time.Hour {
		bad("SessionLifetime is %s; it must be at least RefreshLifetime (%s) and at most 365 days", c.SessionLifetime, c.RefreshLifetime)
	}
	if c.VerifyLifetime < 15*time.Minute || c.VerifyLifetime > 7*24*time.Hour {
		bad("VerifyLifetime is %s; it must be between 15m and 7 days", c.VerifyLifetime)
	}
	if c.ResetLifetime < 15*time.Minute || c.ResetLifetime > time.Hour {
		bad("ResetLifetime is %s; it must be between 15m and 1h (a reset link is a password)", c.ResetLifetime)
	}
	if c.DeletedRetention < 24*time.Hour || c.DeletedRetention > 365*24*time.Hour {
		bad("DeletedRetention is %s; it must be between 24h and 365 days", c.DeletedRetention)
	}
	return errors.Join(errs...)
}
