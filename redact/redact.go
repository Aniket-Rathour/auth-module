// Package redact keeps secrets out of logs. Wrap any slog.Handler with NewHandler and
// every record passes through two filters before it is written:
//
//   - by name: attributes whose key suggests a secret (password, token, secret, key,
//     authorization, cookie, hash, email...) are replaced by [REDACTED], whatever their value;
//   - by shape: values that look like a JWT, a bearer credential, an Argon2 hash, a 256-bit
//     random token, an email address or a secret in a URL query are masked inside any text,
//     including messages and error strings (a database error that quotes a row, say).
//
// It is a safety net, not a licence: the module itself never logs these values, and a test
// checks that. The net catches mistakes made later, by you.
package redact

import (
	"context"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
)

// Mask replaces redacted values.
const Mask = "[REDACTED]"

// sensitiveKeys: an attribute key containing any of these (case-insensitive) is redacted.
var sensitiveKeys = []string{
	"password", "passwd", "passphrase", "secret", "token", "authorization", "auth_header", "cookie",
	"credential", "bearer", "jwt", "signature", "private", "hash", "key", "otp", "recovery", "email",
}

var patterns = []struct {
	re   *regexp.Regexp
	repl string
}{
	{regexp.MustCompile(`eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*`), Mask},                                             // JWT
	{regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}`), "Bearer " + Mask},                                                   // Authorization: Bearer ...
	{regexp.MustCompile(`\$argon2id\$[^\s"']+`), Mask},                                                                                // password hash
	{regexp.MustCompile(`(?i)([?&](?:token|code|password|secret|key|access_token|refresh_token|id_token)=)[^&\s"']+`), "${1}" + Mask}, // secret in a URL
	{regexp.MustCompile(`(^|[^A-Za-z0-9_-])[A-Za-z0-9_-]{43}($|[^A-Za-z0-9_-])`), "${1}" + Mask + "${2}"},                             // 256-bit base64url token
	{regexp.MustCompile(`[A-Za-z0-9._%+'-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+`), "[EMAIL]"},                                           // email address
}

// String masks anything secret-looking in s.
func String(s string) string {
	for _, p := range patterns {
		s = p.re.ReplaceAllString(s, p.repl)
	}
	return s
}

// SensitiveKey reports whether an attribute named key is redacted outright.
func SensitiveKey(key string) bool {
	k := strings.ToLower(key)
	for _, s := range sensitiveKeys {
		if strings.Contains(k, s) {
			return true
		}
	}
	return false
}

// Attr returns a with its value redacted.
func Attr(a slog.Attr) slog.Attr {
	a.Value = a.Value.Resolve()
	if SensitiveKey(a.Key) && a.Value.Kind() != slog.KindGroup {
		return slog.String(a.Key, Mask)
	}
	switch a.Value.Kind() {
	case slog.KindString:
		a.Value = slog.StringValue(String(a.Value.String()))
	case slog.KindGroup:
		if SensitiveKey(a.Key) {
			return slog.String(a.Key, Mask)
		}
		group := a.Value.Group()
		out := make([]slog.Attr, len(group))
		for i, g := range group {
			out[i] = Attr(g)
		}
		a.Value = slog.GroupValue(out...)
	case slog.KindAny:
		// Errors, structs, slices: print them, then scrub the text. Structure is lost, safety is not.
		a.Value = slog.StringValue(String(fmt.Sprintf("%+v", a.Value.Any())))
	}
	return a
}

type handler struct{ next slog.Handler }

// NewHandler wraps next so that everything it receives is redacted first.
func NewHandler(next slog.Handler) slog.Handler { return handler{next} }

func (h handler) Enabled(ctx context.Context, l slog.Level) bool { return h.next.Enabled(ctx, l) }

func (h handler) Handle(ctx context.Context, r slog.Record) error {
	out := slog.NewRecord(r.Time, r.Level, String(r.Message), r.PC)
	r.Attrs(func(a slog.Attr) bool {
		out.AddAttrs(Attr(a))
		return true
	})
	return h.next.Handle(ctx, out)
}

func (h handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	red := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		red[i] = Attr(a)
	}
	return handler{h.next.WithAttrs(red)}
}

func (h handler) WithGroup(name string) slog.Handler { return handler{h.next.WithGroup(name)} }
