package password

import (
	"errors"
	"strings"
	"testing"
)

func newHasher(t testing.TB, p Params) *Hasher {
	t.Helper()
	h, err := New(p)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestHashThenVerifyRoundTrip(t *testing.T) {
	h := newHasher(t, Floor)
	enc, err := h.Hash("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(enc, "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Fatalf("hash does not carry its parameters: %s", enc)
	}
	if !h.Verify("correct horse battery staple", enc) {
		t.Fatal("right password rejected")
	}
}

func TestVerifyRejectsWrongPassword(t *testing.T) {
	h := newHasher(t, Floor)
	enc, _ := h.Hash("correct horse battery staple")
	for _, pw := range []string{"correct horse battery stapl", "Correct horse battery staple", "correct horse battery staple ", ""} {
		if h.Verify(pw, enc) {
			t.Errorf("accepted %q", pw)
		}
	}
}

func TestSameDigitsGetDifferentSalts(t *testing.T) {
	h := newHasher(t, Floor)
	a, _ := h.Hash("same password twice")
	b, _ := h.Hash("same password twice")
	if a == b {
		t.Fatal("two hashes of one password are identical: the salt is not random")
	}
}

func TestVerifyRejectsTamperedAndMalformedHashes(t *testing.T) {
	h := newHasher(t, Floor)
	good, _ := h.Hash("correct horse battery staple")
	parts := strings.Split(good, "$")

	flip := func(s string) string { // change the first character to a different valid base64 one
		c := byte('A')
		if s[0] == 'A' {
			c = 'B'
		}
		return string(c) + s[1:]
	}
	cases := map[string]string{
		"empty":             "",
		"garbage":           "not a hash",
		"bcrypt":            "$2a$10$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234",
		"argon2i":           strings.Replace(good, "argon2id", "argon2i", 1),
		"old version":       strings.Replace(good, "v=19", "v=16", 1),
		"edited key":        strings.Join([]string{"", parts[1], parts[2], parts[3], parts[4], flip(parts[5])}, "$"),
		"edited salt":       strings.Join([]string{"", parts[1], parts[2], parts[3], flip(parts[4]), parts[5]}, "$"),
		"truncated":         good[:len(good)-6],
		"missing field":     strings.Join(parts[:5], "$"),
		"extra field":       good + "$x",
		"padded base64":     good + "=",
		"negative memory":   strings.Replace(good, "m=19456", "m=-1", 1),
		"memory bomb":       strings.Replace(good, "m=19456", "m=4294967295", 1),
		"time bomb":         strings.Replace(good, "t=2", "t=4294967295", 1),
		"zero threads":      strings.Replace(good, "p=1", "p=0", 1),
		"too many threads":  strings.Replace(good, "p=1", "p=255", 1),
		"params reordered":  strings.Replace(good, "m=19456,t=2,p=1", "t=2,m=19456,p=1", 1),
		"params with space": strings.Replace(good, "m=19456,t=2,p=1", "m=19456, t=2,p=1", 1),
	}
	for name, enc := range cases {
		if h.Verify("correct horse battery staple", enc) {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestEmptyAndOversizedInput(t *testing.T) {
	h := newHasher(t, Floor)
	if _, err := h.Hash(""); !errors.Is(err, ErrEmpty) {
		t.Errorf("empty: %v", err)
	}
	huge := strings.Repeat("a", MaxPasswordBytes+1)
	if _, err := h.Hash(huge); !errors.Is(err, ErrTooLong) {
		t.Errorf("huge: %v", err)
	}
	enc, _ := h.Hash(strings.Repeat("a", MaxPasswordBytes))
	if !h.Verify(strings.Repeat("a", MaxPasswordBytes), enc) {
		t.Error("longest allowed password failed to round trip")
	}
	if h.Verify(huge, enc) {
		t.Error("oversized password verified")
	}
}

func TestNeedsRehashWhenParametersChange(t *testing.T) {
	old := newHasher(t, Floor)
	stronger := Floor
	stronger.Time = 3
	now := newHasher(t, stronger)

	enc, _ := old.Hash("correct horse battery staple")
	if old.NeedsRehash(enc) {
		t.Error("hash with current parameters flagged as outdated")
	}
	if !now.NeedsRehash(enc) {
		t.Error("hash with old parameters not flagged")
	}
	if !now.Verify("correct horse battery staple", enc) {
		t.Error("old hash stopped verifying after the parameters were raised")
	}
	if !now.NeedsRehash("garbage") {
		t.Error("unreadable hash not flagged")
	}
}

func TestNewRefusesWeakOrAbsurdParameters(t *testing.T) {
	weak := []Params{
		{Memory: 1024, Time: 2, Threads: 1, SaltLen: 16, KeyLen: 32},
		{Memory: Floor.Memory, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32},
		{Memory: Floor.Memory, Time: 2, Threads: 0, SaltLen: 16, KeyLen: 32},
		{Memory: Floor.Memory, Time: 2, Threads: 1, SaltLen: 4, KeyLen: 32},
		{Memory: Floor.Memory, Time: 2, Threads: 1, SaltLen: 16, KeyLen: 8},
		{Memory: 1 << 30, Time: 2, Threads: 1, SaltLen: 16, KeyLen: 32},
		{},
	}
	for i, p := range weak {
		if _, err := New(p); !errors.Is(err, ErrWeakParams) {
			t.Errorf("case %d: %v", i, err)
		}
	}
	if _, err := New(Recommended); err != nil {
		t.Errorf("Recommended refused: %v", err)
	}
}

func TestDummyDoesNotPanicAndIsSilent(t *testing.T) {
	newHasher(t, Floor).Dummy("anything")
}

func TestPolicy(t *testing.T) {
	p := DefaultPolicy
	long := strings.Repeat("a", 128)
	tests := []struct {
		name string
		pw   string
		want error
	}{
		{"exactly min", "abcdefghijkl", nil},
		{"one short", "abcdefghijk", ErrTooShort},
		{"empty", "", ErrTooShort},
		{"exactly max", long, nil},
		{"one over", long + "a", ErrPolicyTooLong},
		{"no composition rules", "alllowercaseletters", nil},
		{"characters, not bytes", strings.Repeat("é", 12), nil},
		{"emoji count as one", strings.Repeat("🔑", 12), nil},
		{"short in characters", strings.Repeat("🔑", 11), ErrTooShort},
		{"invalid utf8", "abcdefghijkl\xff", ErrInvalidText},
	}
	for _, tc := range tests {
		if err := p.Validate(tc.pw); !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v, want %v", tc.name, err, tc.want)
		}
	}
}

// FuzzVerify checks that no input, however broken, makes Verify panic, and that no hash
// accepts two different passwords.
func FuzzVerify(f *testing.F) {
	h, err := New(Floor)
	if err != nil {
		f.Fatal(err)
	}
	good, _ := h.Hash("seed password value")
	f.Add("seed password value", good)
	f.Add("x", "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	f.Add("", "")
	f.Fuzz(func(t *testing.T, pw, enc string) {
		if h.Verify(pw, enc) && h.Verify(pw+"x", enc) {
			t.Fatalf("hash %q accepts both %q and %q", enc, pw, pw+"x")
		}
	})
}
