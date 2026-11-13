package redact_test

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/Aniket-Rathour/auth-module/redact"
)

const (
	jwt      = "eyJhbGciOiJFZERTQSIsImtpZCI6ImsxIn0.eyJzdWIiOiJ1c2VyLTEifQ.c2lnbmF0dXJlLWJ5dGVzLWhlcmU"
	rawToken = "q3Zr9mYk2vJp0xWc7LtBn5HdA8sUe1GfXoIiKaQzTMY" // 43 chars
	phc      = "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
)

func logTo(t *testing.T, f func(*slog.Logger)) string {
	t.Helper()
	var buf bytes.Buffer
	f(slog.New(redact.NewHandler(slog.NewJSONHandler(&buf, nil))))
	return buf.String()
}

func TestSecretsAreMaskedWhereverTheyAppear(t *testing.T) {
	secrets := map[string]string{
		"jwt": jwt, "raw token": rawToken, "argon2 hash": phc, "email": "alice@example.com",
	}
	for name, s := range secrets {
		out := logTo(t, func(l *slog.Logger) {
			l.Info("saw "+s+" in the message", "note", "value was "+s, "err", errors.New("driver: row "+s+" rejected"), "group", slog.GroupValue(slog.String("inner", s)))
		})
		if strings.Contains(out, s) {
			t.Errorf("%s leaked: %s", name, out)
		}
		if strings.Count(out, "REDACTED")+strings.Count(out, "[EMAIL]") < 4 {
			t.Errorf("%s: expected the message, a string, an error and a group member to all be masked: %s", name, out)
		}
	}
}

func TestSensitiveKeysAreMaskedWhateverTheValue(t *testing.T) {
	out := logTo(t, func(l *slog.Logger) {
		l.Info("x", "password", "hunter2", "Refresh_Token", "abc", "authorization", "Basic Zm9v", "Set-Cookie", "sid=1",
			"api_key", "k", "password_hash", "h", "user_email", "bob", "limiter_key", "login:acct:bob", "otp", "123456")
	})
	for _, v := range []string{"hunter2", `"abc"`, "Zm9v", "sid=1", `"k"`, `"h"`, `"bob"`, "login:acct:bob", "123456"} {
		if strings.Contains(out, v) {
			t.Errorf("%s leaked: %s", v, out)
		}
	}
	if strings.Count(out, "[REDACTED]") != 9 {
		t.Errorf("expected 9 masks: %s", out)
	}
}

func TestBearerAndURLSecretsAreMasked(t *testing.T) {
	out := logTo(t, func(l *slog.Logger) {
		l.Info("hdr", "line", "Authorization: Bearer abcdefghijklmnop.qrstuv", "url", "https://x.example/verify?token=SUPERSECRETVALUE&next=/home", "other", "https://x.example/p?a=1&code=424242")
	})
	for _, v := range []string{"abcdefghijklmnop", "SUPERSECRETVALUE", "424242"} {
		if strings.Contains(out, v) {
			t.Errorf("%s leaked: %s", v, out)
		}
	}
	if !strings.Contains(out, "next=/home") || !strings.Contains(out, "a=1") {
		t.Errorf("harmless query parameters were damaged: %s", out)
	}
}

func TestHarmlessValuesPassThrough(t *testing.T) {
	out := logTo(t, func(l *slog.Logger) {
		l.Info("login_failed", "event", "login_failed", "user_id", "3f2a9c0de1b84a5f9d0c7e6b5a4f3e2d", "ip", "203.0.113.9",
			"reason", "status_locked", "count", 42, "took", 1500*time.Millisecond, "ok", true, "path", "/auth/login")
	})
	for _, v := range []string{"login_failed", "3f2a9c0de1b84a5f9d0c7e6b5a4f3e2d", "203.0.113.9", "status_locked", "42", "/auth/login", "true"} {
		if !strings.Contains(out, v) {
			t.Errorf("%s was masked: %s", v, out)
		}
	}
	if strings.Contains(out, "REDACTED") {
		t.Errorf("something harmless was masked: %s", out)
	}
}

func TestWithAttrsAndWithGroupAreRedactedToo(t *testing.T) {
	out := logTo(t, func(l *slog.Logger) {
		l.With("password", "hunter2", "ctx", "tok "+rawToken).WithGroup("req").Info("hello", "refresh_token", "abc")
	})
	for _, v := range []string{"hunter2", rawToken, `"abc"`} {
		if strings.Contains(out, v) {
			t.Errorf("%s leaked: %s", v, out)
		}
	}
	if !strings.Contains(out, `"req":{`) {
		t.Errorf("group structure lost: %s", out)
	}
}

func TestSensitiveGroupIsMaskedWhole(t *testing.T) {
	out := logTo(t, func(l *slog.Logger) {
		l.Info("x", slog.Group("credentials", slog.String("user", "u"), slog.String("pw", "p")))
	})
	if strings.Contains(out, `"u"`) || strings.Contains(out, `"p"`) {
		t.Errorf("leaked: %s", out)
	}
}

func TestStringHelper(t *testing.T) {
	got := redact.String("a " + jwt + " b " + rawToken + " c")
	if strings.Contains(got, "eyJ") || strings.Contains(got, rawToken) || !strings.HasPrefix(got, "a ") || !strings.HasSuffix(got, " c") {
		t.Errorf("%q", got)
	}
	if redact.String("nothing to see here") != "nothing to see here" {
		t.Error("plain text changed")
	}
}
