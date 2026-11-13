package auth_test

import (
	"errors"
	"strings"
	"testing"

	auth "github.com/Aniket-Rathour/auth-module"
)

func TestNormalizeEmailAccepts(t *testing.T) {
	tests := map[string]string{
		"alice@example.com":                "alice@example.com",
		"  Alice@Example.COM\n":            "alice@example.com",
		"first.last+tag@sub.example.co.uk": "first.last+tag@sub.example.co.uk",
		"a@b.io":                           "a@b.io",
		"o'brien@example.com":              "o'brien@example.com",
		"x_y-z@exa-mple.com":               "x_y-z@exa-mple.com",
	}
	for in, want := range tests {
		got, err := auth.NormalizeEmail(in)
		if err != nil || got != want {
			t.Errorf("%q: got %q, %v; want %q", in, got, err, want)
		}
	}
}

func TestNormalizeEmailRejects(t *testing.T) {
	bad := []string{
		"", "   ", "plain", "@example.com", "alice@", "alice@@example.com", "a@b",
		"a b@example.com", "a\n@example.com", "a\x00@example.com",
		"<a@example.com>", "Alice <a@example.com>", `"a b"@example.com`, "a@example.com (comment)",
		"a@example.com, b@example.com", "a@.example.com", "a@example..com", "a@example.com.", "a@-example.com",
		"a@exa_mple.com", ".a@example.com", "a.@example.com", "a..b@example.com",
		"ü@example.com", "a@bücher.de", "a@exämple.com",
		strings.Repeat("a", 65) + "@example.com",
		strings.Repeat("a", 60) + "@" + strings.Repeat("b", 200) + ".com",
	}
	for _, in := range bad {
		if got, err := auth.NormalizeEmail(in); !errors.Is(err, auth.ErrInvalidEmail) {
			t.Errorf("%q accepted as %q", in, got)
		}
	}
}

func TestNormalizeEmailIsIdempotent(t *testing.T) {
	once, _ := auth.NormalizeEmail(" Bob@Example.com ")
	twice, err := auth.NormalizeEmail(once)
	if err != nil || once != twice {
		t.Fatalf("%q then %q (%v)", once, twice, err)
	}
}

func FuzzNormalizeEmail(f *testing.F) {
	for _, s := range []string{"a@b.co", " A@B.CO ", "", "a@b", "\"x\"@y.z", "a@b.c\x00"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		out, err := auth.NormalizeEmail(in)
		if err != nil {
			return
		}
		again, err2 := auth.NormalizeEmail(out)
		if err2 != nil || again != out {
			t.Fatalf("%q -> %q -> %q (%v)", in, out, again, err2)
		}
		if out != strings.ToLower(out) || strings.ContainsAny(out, " \t\r\n") || len(out) > 254 {
			t.Fatalf("unsafe output %q", out)
		}
	})
}
