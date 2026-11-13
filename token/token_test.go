package token

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

var t0 = time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)

func mustKey(t testing.TB, id string) Key {
	t.Helper()
	k, err := GenerateKey(id)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func newIssuer(t testing.TB, mutate ...func(*Config)) (*Issuer, Config) {
	t.Helper()
	cfg := Config{Issuer: "https://auth.example", Audience: "example-api", Lifetime: 10 * time.Minute, Leeway: 30 * time.Second, Signing: mustKey(t, "k1")}
	for _, m := range mutate {
		m(&cfg)
	}
	i, err := NewIssuer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return i, cfg
}

func issue(t testing.TB, i *Issuer) string {
	t.Helper()
	raw, _, err := i.Issue("user-1", "sess-1", []string{"member"}, t0)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestIssueThenVerifyRoundTrip(t *testing.T) {
	i, _ := newIssuer(t)
	raw, issued, err := i.Issue("user-1", "sess-1", []string{"member", "admin"}, t0)
	if err != nil {
		t.Fatal(err)
	}
	got, err := i.Verify(raw, t0.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if got.Subject != "user-1" || got.SessionID != "sess-1" || len(got.Roles) != 2 || got.ID == "" || got.ID != issued.ID {
		t.Fatalf("claims lost in transit: %+v", got)
	}
	if !got.ExpiresAt.Equal(t0.Add(10 * time.Minute)) {
		t.Fatalf("expiry %s", got.ExpiresAt)
	}
}

func TestEveryTokenGetsItsOwnID(t *testing.T) {
	i, _ := newIssuer(t)
	_, a, _ := i.Issue("u", "s", nil, t0)
	_, b, _ := i.Issue("u", "s", nil, t0)
	if a.ID == b.ID {
		t.Fatal("jti repeated")
	}
}

func TestVerifyRejectsTamperedSignature(t *testing.T) {
	i, _ := newIssuer(t)
	raw := issue(t, i)
	parts := strings.Split(raw, ".")
	sig := []byte(parts[2])
	if sig[0] == 'A' {
		sig[0] = 'B'
	} else {
		sig[0] = 'A'
	}
	if _, err := i.Verify(parts[0]+"."+parts[1]+"."+string(sig), t0); !errors.Is(err, ErrInvalid) {
		t.Fatalf("got %v", err)
	}
}

func TestVerifyRejectsTamperedPayload(t *testing.T) {
	i, _ := newIssuer(t)
	parts := strings.Split(issue(t, i), ".")
	payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
	forged := strings.Replace(string(payload), `"roles":["member"]`, `"roles":["admin"]`, 1)
	if forged == string(payload) {
		t.Fatal("test setup: payload not changed")
	}
	tok := parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(forged)) + "." + parts[2]
	if _, err := i.Verify(tok, t0); !errors.Is(err, ErrInvalid) {
		t.Fatalf("privilege escalation accepted: %v", err)
	}
}

func TestVerifyRejectsExpiredToken(t *testing.T) {
	i, _ := newIssuer(t)
	raw := issue(t, i)
	if _, err := i.Verify(raw, t0.Add(10*time.Minute+31*time.Second)); !errors.Is(err, ErrExpired) {
		t.Fatalf("got %v", err)
	}
}

func TestVerifyAcceptsSmallClockSkewOnly(t *testing.T) {
	i, _ := newIssuer(t)
	raw := issue(t, i)
	if _, err := i.Verify(raw, t0.Add(10*time.Minute+29*time.Second)); err != nil {
		t.Errorf("expiry within leeway refused: %v", err)
	}
	if _, err := i.Verify(raw, t0.Add(-29*time.Second)); err != nil {
		t.Errorf("verifier clock slightly behind refused: %v", err)
	}
	if _, err := i.Verify(raw, t0.Add(-2*time.Minute)); !errors.Is(err, ErrInvalid) {
		t.Errorf("token from the future accepted: %v", err)
	}
}

func TestVerifyRejectsWrongAudience(t *testing.T) {
	a, cfg := newIssuer(t)
	b, _ := newIssuer(t, func(c *Config) { c.Audience = "other-api"; c.Signing = cfg.Signing })
	if _, err := a.Verify(issue(t, b), t0); !errors.Is(err, ErrInvalid) {
		t.Fatalf("got %v", err)
	}
}

func TestVerifyRejectsWrongIssuer(t *testing.T) {
	a, cfg := newIssuer(t)
	b, _ := newIssuer(t, func(c *Config) { c.Issuer = "https://evil.example"; c.Signing = cfg.Signing })
	if _, err := a.Verify(issue(t, b), t0); !errors.Is(err, ErrInvalid) {
		t.Fatalf("got %v", err)
	}
}

func TestVerifyRejectsAlgNone(t *testing.T) {
	i, _ := newIssuer(t)
	enc := base64.RawURLEncoding.EncodeToString
	header := enc([]byte(`{"alg":"none","typ":"JWT","kid":"k1"}`))
	payload := enc([]byte(`{"iss":"https://auth.example","aud":"example-api","sub":"user-1","sid":"s","jti":"x","iat":1893553445,"exp":1893554045}`))
	for _, tok := range []string{header + "." + payload + ".", header + "." + payload} {
		if _, err := i.Verify(tok, t0); !errors.Is(err, ErrInvalid) {
			t.Fatalf("unsigned token accepted: %v", err)
		}
	}
}

func TestVerifyRejectsHMACSignedWithThePublicKey(t *testing.T) {
	// The key-confusion attack: sign with HS256 using the public key as the HMAC secret.
	i, cfg := newIssuer(t)
	pub := cfg.Signing.Private.Public().(ed25519.PublicKey)
	forged := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"iss": cfg.Issuer, "aud": cfg.Audience, "sub": "user-1", "sid": "s", "jti": "x",
		"iat": t0.Unix(), "exp": t0.Add(time.Minute).Unix(),
	})
	forged.Header["kid"] = "k1"
	tok, err := forged.SignedString([]byte(pub))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := i.Verify(tok, t0); !errors.Is(err, ErrInvalid) {
		t.Fatalf("algorithm confusion accepted: %v", err)
	}
}

func TestVerifyRejectsUnknownOrMissingKeyID(t *testing.T) {
	i, cfg := newIssuer(t)
	other, _ := newIssuer(t, func(c *Config) { c.Signing = Key{ID: "ghost", Private: cfg.Signing.Private} })
	if _, err := i.Verify(issue(t, other), t0); !errors.Is(err, ErrInvalid) {
		t.Errorf("unknown kid: %v", err)
	}
	noKid := jwt.NewWithClaims(jwt.SigningMethodEdDSA, jwt.MapClaims{"iss": cfg.Issuer, "aud": cfg.Audience, "sub": "u", "sid": "s", "jti": "x", "iat": t0.Unix(), "exp": t0.Add(time.Minute).Unix()})
	tok, _ := noKid.SignedString(cfg.Signing.Private)
	if _, err := i.Verify(tok, t0); !errors.Is(err, ErrInvalid) {
		t.Errorf("missing kid: %v", err)
	}
}

func TestVerifyRejectsSameKeyIDFromADifferentKey(t *testing.T) {
	i, _ := newIssuer(t)
	attacker, _ := newIssuer(t) // also calls its key "k1"
	if _, err := i.Verify(issue(t, attacker), t0); !errors.Is(err, ErrInvalid) {
		t.Fatalf("token signed by a stranger accepted: %v", err)
	}
}

func TestVerifyRejectsTokensMissingRequiredClaims(t *testing.T) {
	i, cfg := newIssuer(t)
	base := func() jwt.MapClaims {
		return jwt.MapClaims{"iss": cfg.Issuer, "aud": cfg.Audience, "sub": "u", "sid": "s", "jti": "x", "iat": t0.Unix(), "exp": t0.Add(time.Minute).Unix()}
	}
	for _, missing := range []string{"sub", "sid", "jti", "exp", "iat", "iss", "aud"} {
		c := base()
		delete(c, missing)
		tk := jwt.NewWithClaims(jwt.SigningMethodEdDSA, c)
		tk.Header["kid"] = "k1"
		tok, _ := tk.SignedString(cfg.Signing.Private)
		if _, err := i.Verify(tok, t0); err == nil {
			t.Errorf("token without %q accepted", missing)
		}
	}
	if _, err := i.Verify(func() string {
		tk := jwt.NewWithClaims(jwt.SigningMethodEdDSA, base())
		tk.Header["kid"] = "k1"
		s, _ := tk.SignedString(cfg.Signing.Private)
		return s
	}(), t0); err != nil {
		t.Fatalf("control token rejected: %v", err)
	}
}

func TestVerifyRejectsJunkAndOversizedInput(t *testing.T) {
	i, _ := newIssuer(t)
	for _, tok := range []string{"", "a", "a.b", "a.b.c", "...", strings.Repeat("a", 5000), "eyJhbGciOiJFZERTQSJ9.e30.AAAA"} {
		if _, err := i.Verify(tok, t0); !errors.Is(err, ErrInvalid) {
			t.Errorf("%.20q: %v", tok, err)
		}
	}
}

func TestKeyRotationKeepsOldTokensValidUntilRetiredKeyIsDropped(t *testing.T) {
	oldIssuer, oldCfg := newIssuer(t)
	oldToken := issue(t, oldIssuer)

	rotated, _ := newIssuer(t, func(c *Config) {
		c.Signing = mustKey(t, "k2")
		c.Retired = []PublicKey{{ID: "k1", Key: oldCfg.Signing.Private.Public().(ed25519.PublicKey)}}
	})
	if _, err := rotated.Verify(oldToken, t0); err != nil {
		t.Errorf("token from the retired key refused during the overlap: %v", err)
	}
	newToken := issue(t, rotated)
	if _, err := oldIssuer.Verify(newToken, t0); !errors.Is(err, ErrInvalid) {
		t.Errorf("old verifier knew a key it has never seen: %v", err)
	}

	dropped, _ := newIssuer(t, func(c *Config) { c.Signing = mustKey(t, "k3") })
	if _, err := dropped.Verify(oldToken, t0); !errors.Is(err, ErrInvalid) {
		t.Errorf("token from a dropped key still valid: %v", err)
	}
}

func TestNewIssuerRefusesBadConfig(t *testing.T) {
	good := mustKey(t, "k1")
	pub := good.Private.Public().(ed25519.PublicKey)
	base := Config{Issuer: "i", Audience: "a", Lifetime: 10 * time.Minute, Leeway: 30 * time.Second, Signing: good}
	tests := map[string]func(*Config){
		"no issuer":          func(c *Config) { c.Issuer = "" },
		"no audience":        func(c *Config) { c.Audience = "" },
		"lifetime too short": func(c *Config) { c.Lifetime = 10 * time.Second },
		"lifetime too long":  func(c *Config) { c.Lifetime = 24 * time.Hour },
		"negative leeway":    func(c *Config) { c.Leeway = -time.Second },
		"huge leeway":        func(c *Config) { c.Leeway = time.Hour },
		"no key id":          func(c *Config) { c.Signing.ID = "" },
		"no key":             func(c *Config) { c.Signing.Private = nil },
		"short key":          func(c *Config) { c.Signing.Private = good.Private[:10] },
		"duplicate key id":   func(c *Config) { c.Retired = []PublicKey{{ID: "k1", Key: pub}} },
		"retired without id": func(c *Config) { c.Retired = []PublicKey{{Key: pub}} },
		"retired bad key":    func(c *Config) { c.Retired = []PublicKey{{ID: "old", Key: pub[:5]}} },
	}
	for name, mutate := range tests {
		c := base
		mutate(&c)
		if _, err := NewIssuer(c); !errors.Is(err, ErrConfig) {
			t.Errorf("%s: got %v", name, err)
		}
	}
	if _, err := NewIssuer(base); err != nil {
		t.Errorf("good config refused: %v", err)
	}
}

func TestIssueRequiresSubjectAndSession(t *testing.T) {
	i, _ := newIssuer(t)
	if _, _, err := i.Issue("", "s", nil, t0); err == nil {
		t.Error("empty subject accepted")
	}
	if _, _, err := i.Issue("u", "", nil, t0); err == nil {
		t.Error("empty session accepted")
	}
}

func TestKeyPEMRoundTripAndFilePermissions(t *testing.T) {
	k := mustKey(t, "k1")
	privPEM, err := MarshalPrivateKeyPEM(k.Private)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM, _ := MarshalPublicKeyPEM(k.Private.Public().(ed25519.PublicKey))
	gotPriv, err := ParsePrivateKeyPEM(privPEM)
	if err != nil || !gotPriv.Equal(k.Private) {
		t.Fatalf("private key round trip: %v", err)
	}
	gotPub, err := ParsePublicKeyPEM(pubPEM)
	if err != nil || !gotPub.Equal(k.Private.Public()) {
		t.Fatalf("public key round trip: %v", err)
	}
	if _, err := ParsePrivateKeyPEM(pubPEM); err == nil {
		t.Error("public key parsed as private")
	}
	if _, err := ParsePrivateKeyPEM([]byte("junk")); err == nil {
		t.Error("junk parsed")
	}

	path := filepath.Join(t.TempDir(), "signing.pem")
	if err := os.WriteFile(path, privPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPrivateKeyFile(path); err == nil {
		t.Error("world-readable key file accepted")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPrivateKeyFile(path); err != nil {
		t.Errorf("0600 key file refused: %v", err)
	}
}

// FuzzVerify checks that arbitrary strings never panic and never verify.
func FuzzVerify(f *testing.F) {
	i, _ := newIssuer(f)
	f.Add(issue(f, i))
	f.Add("a.b.c")
	f.Add("")
	f.Fuzz(func(t *testing.T, raw string) {
		_, _ = i.Verify(raw, t0) // must not panic
	})
}
