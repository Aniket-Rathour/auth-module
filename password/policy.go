package password

import (
	"errors"
	"unicode/utf8"
)

var (
	// ErrTooShort means the password is under the policy minimum.
	ErrTooShort = errors.New("password: too short")
	// ErrPolicyTooLong means the password is over the policy maximum.
	ErrPolicyTooLong = errors.New("password: too long")
	// ErrInvalidText means the password is not valid UTF-8.
	ErrInvalidText = errors.New("password: not valid UTF-8 text")
)

// Policy is the length rule for new passwords. There are no composition rules (digits,
// symbols, mixed case): they push people to "Password1!" and add no safety. Length does.
type Policy struct {
	MinLen int // in characters (Unicode code points)
	MaxLen int // cap so that a huge input cannot be used to burn CPU
}

// DefaultPolicy asks for 12 to 128 characters.
var DefaultPolicy = Policy{MinLen: 12, MaxLen: 128}

// Validate checks pw against the policy. Characters are counted, not bytes, so a
// passphrase in any script gets the same treatment.
func (p Policy) Validate(pw string) error {
	if !utf8.ValidString(pw) {
		return ErrInvalidText
	}
	switch n := utf8.RuneCountInString(pw); {
	case n < p.MinLen:
		return ErrTooShort
	case n > p.MaxLen:
		return ErrPolicyTooLong
	}
	return nil
}
