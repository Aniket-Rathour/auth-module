package auth

import (
	"net/mail"
	"strings"
)

const (
	maxEmailLen = 254 // RFC 5321 path limit
	maxLocalLen = 64
)

// NormalizeEmail trims and lowercases an address and checks that it is a plain
// "local@domain" address, returning the form to store and compare. Every place that
// accepts an email must go through this one function, or "Alice@x.com" and "alice@x.com"
// become two accounts.
//
// It is deliberately stricter than the RFCs: ASCII only, no display names ("A <a@b.c>"),
// no quoted local parts, no comments, and the domain needs a dot. Real people's addresses
// pass; the odd corners that cause parsing differences between systems do not. Internationalised
// addresses can be added later with explicit IDNA handling.
func NormalizeEmail(s string) (string, error) {
	e := strings.ToLower(strings.TrimSpace(s))
	if e == "" || len(e) > maxEmailLen {
		return "", ErrInvalidEmail
	}
	for i := 0; i < len(e); i++ {
		if c := e[i]; c <= ' ' || c >= 0x7f {
			return "", ErrInvalidEmail
		}
	}
	parsed, err := mail.ParseAddress(e)
	if err != nil || parsed.Name != "" || parsed.Address != e {
		return "", ErrInvalidEmail
	}
	at := strings.LastIndexByte(e, '@')
	local, domain := e[:at], e[at+1:]
	if local == "" || len(local) > maxLocalLen || strings.HasPrefix(local, ".") || strings.HasSuffix(local, ".") || strings.Contains(local, "..") || !strings.Contains(domain, ".") ||
		strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") || strings.Contains(domain, "..") ||
		strings.HasPrefix(domain, "-") || strings.ContainsAny(domain, "_!#$%&'*+/=?^`{|}~\"\\,;:<>()[]") {
		return "", ErrInvalidEmail
	}
	return e, nil
}
