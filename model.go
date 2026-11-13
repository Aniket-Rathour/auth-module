package auth

import "time"

// Status is where an account is in its life. Only StatusActive accounts can log in.
type Status string

const (
	StatusUnverified Status = "unverified" // registered, email not confirmed yet
	StatusActive     Status = "active"
	StatusLocked     Status = "locked" // blocked by an operator
	StatusDeleted    Status = "deleted"
)

// User is an account. PasswordHash is the encoded Argon2id string, never the password.
type User struct {
	ID           string
	Email        string // normalized: see NormalizeEmail
	PasswordHash string
	Status       Status
	Roles        []string
	MFAEnabled   bool
	CreatedAt    time.Time
	DeletedAt    *time.Time // set when the account was deleted; the row is purged after the retention period
}

// UserUpdate lists the fields to change; nil fields are left alone. One call changes them
// all or none, so "new password and new status" can never half happen.
type UserUpdate struct {
	Email        *string
	PasswordHash *string
	Status       *Status
	DeletedAt    *time.Time
}

// ClientInfo describes who is calling. The transport layer fills it in.
type ClientInfo struct {
	IP        string
	UserAgent string
	Device    string // optional label such as "Firefox on Linux"
}

// Session is one login on one device. Its refresh tokens form a family: using any
// token from the family twice revokes the whole session.
type Session struct {
	ID        string
	UserID    string
	FamilyID  string
	Device    string
	IP        string
	UserAgent string
	CreatedAt time.Time
	ExpiresAt time.Time  // absolute end of the session, whatever the refresh tokens say
	RevokedAt *time.Time // nil while the session is alive
}

// Revoked reports whether the session was ended on purpose.
func (s Session) Revoked() bool { return s.RevokedAt != nil }

// RefreshToken is the stored side of a refresh token: only a hash of the token, never the token.
type RefreshToken struct {
	Hash      string // SHA-256 of the raw token
	SessionID string
	FamilyID  string
	UserID    string
	CreatedAt time.Time
	ExpiresAt time.Time
	UsedAt    *time.Time // set the first time the token is exchanged
}

// Purpose says what a one-time email token is for.
type Purpose string

const (
	PurposeVerifyEmail   Purpose = "verify_email"
	PurposeResetPassword Purpose = "reset_password"
	PurposeChangeEmail   Purpose = "change_email"
)

// OneTimeToken is a single-use link token (email verification, later password reset).
// Like refresh tokens, only the hash is stored.
type OneTimeToken struct {
	Hash      string
	Purpose   Purpose
	UserID    string
	Data      string // purpose-specific payload: the new address for PurposeChangeEmail
	ExpiresAt time.Time
}

// Notice is a courtesy email telling the owner that something about the account changed.
type Notice string

const (
	NoticePasswordChanged Notice = "password_changed"
	NoticeEmailChanged    Notice = "email_changed" // sent to the OLD address
	NoticeAccountDeleted  Notice = "account_deleted"
)

// Tokens is what a successful login or refresh returns to the caller.
type Tokens struct {
	AccessToken      string
	AccessExpiresAt  time.Time
	RefreshToken     string
	RefreshExpiresAt time.Time
	SessionID        string
}

// Principal is the caller identity established from a valid access token.
type Principal struct {
	UserID    string
	SessionID string
	Roles     []string
}
