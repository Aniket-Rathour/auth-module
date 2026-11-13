// Package token signs and verifies short-lived access tokens: JWTs signed with Ed25519.
//
// A JWT is three base64url parts joined by dots: a header (algorithm, key id), a payload
// (the claims) and a signature over the first two. Anyone can read a JWT; the signature
// only proves who made it and that nobody edited it. The classic mistakes are all in
// verification, so this package fixes them in one place: the algorithm is pinned to
// EdDSA (never read from the token, so "alg":"none" and HMAC-with-the-public-key tricks
// fail), the key is chosen by key id from a set you provide, and expiry, issuer and
// audience must all match. See docs/adr/0001-token-design.md for the reasoning.
package token

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/Aniket-Rathour/auth-module/internal/secret"
)

var (
	// ErrInvalid is returned for every token that fails verification except an expired
	// one: bad signature, wrong algorithm, wrong issuer or audience, unknown key,
	// malformed. Callers should answer all of them the same way.
	ErrInvalid = errors.New("token: invalid")
	// ErrExpired is returned for a token that was valid but is past its expiry.
	ErrExpired = errors.New("token: expired")
	// ErrConfig is wrapped by every error from NewIssuer.
	ErrConfig = errors.New("token: bad configuration")
)

const (
	// MinLifetime and MaxLifetime bound the access token lifetime. Short lifetimes are
	// the only revocation an access token has, so long ones are refused.
	MinLifetime = time.Minute
	MaxLifetime = time.Hour
	// MaxLeeway bounds the clock skew tolerance.
	MaxLeeway = 2 * time.Minute

	maxTokenBytes = 4096
)

// Key is a signing key and its id. The id goes in the token header (kid), so that
// verifiers can tell which key to use while keys are being rotated.
type Key struct {
	ID      string
	Private ed25519.PrivateKey
}

// PublicKey is a verification key by id. List retired signing keys here until every
// token they signed has expired.
type PublicKey struct {
	ID  string
	Key ed25519.PublicKey
}

// Config sets up an Issuer.
type Config struct {
	Issuer   string        // iss claim, required
	Audience string        // aud claim, required
	Lifetime time.Duration // access token lifetime, MinLifetime..MaxLifetime
	Leeway   time.Duration // clock skew tolerated when verifying, 0..MaxLeeway; say it out loud, e.g. 30s
	Signing  Key           // the key new tokens are signed with
	Retired  []PublicKey   // keys that no longer sign but still verify
}

// Claims are the facts a verified access token carries.
type Claims struct {
	Subject   string // user id (sub)
	SessionID string // session id (sid); the server can revoke the session
	Roles     []string
	ID        string // unique token id (jti)
	IssuedAt  time.Time
	ExpiresAt time.Time
}

// Issuer signs and verifies access tokens. It is safe for concurrent use.
type Issuer struct {
	cfg  Config
	keys map[string]ed25519.PublicKey
	opts []jwt.ParserOption
}

type wireClaims struct {
	SessionID string   `json:"sid"`
	Roles     []string `json:"roles,omitempty"`
	jwt.RegisteredClaims
}

// NewIssuer checks cfg and returns an Issuer. It fails loudly on a missing key, an
// unusable lifetime or a duplicate key id.
func NewIssuer(cfg Config) (*Issuer, error) {
	bad := func(format string, a ...any) error { return fmt.Errorf("%w: %s", ErrConfig, fmt.Sprintf(format, a...)) }
	switch {
	case cfg.Issuer == "":
		return nil, bad("issuer is empty")
	case cfg.Audience == "":
		return nil, bad("audience is empty")
	case cfg.Lifetime < MinLifetime || cfg.Lifetime > MaxLifetime:
		return nil, bad("lifetime %s is outside %s..%s", cfg.Lifetime, MinLifetime, MaxLifetime)
	case cfg.Leeway < 0 || cfg.Leeway > MaxLeeway:
		return nil, bad("leeway %s is outside 0..%s", cfg.Leeway, MaxLeeway)
	case cfg.Signing.ID == "":
		return nil, bad("signing key id is empty")
	case len(cfg.Signing.Private) != ed25519.PrivateKeySize:
		return nil, bad("signing key is not an Ed25519 private key")
	}
	keys := map[string]ed25519.PublicKey{cfg.Signing.ID: cfg.Signing.Private.Public().(ed25519.PublicKey)}
	for _, r := range cfg.Retired {
		if r.ID == "" || len(r.Key) != ed25519.PublicKeySize {
			return nil, bad("retired key %q is not a valid Ed25519 public key", r.ID)
		}
		if _, dup := keys[r.ID]; dup {
			return nil, bad("key id %q is used twice", r.ID)
		}
		keys[r.ID] = r.Key
	}
	return &Issuer{
		cfg:  cfg,
		keys: keys,
		opts: []jwt.ParserOption{
			jwt.WithValidMethods([]string{jwt.SigningMethodEdDSA.Alg()}), // pinned; never trust the header
			jwt.WithIssuer(cfg.Issuer),
			jwt.WithAudience(cfg.Audience),
			jwt.WithLeeway(cfg.Leeway),
			jwt.WithExpirationRequired(),
			jwt.WithIssuedAt(),
		},
	}, nil
}

// Issue signs an access token for sub (user id) in session sid, valid from now for the
// configured lifetime. now is a parameter so that tests control the clock.
func (i *Issuer) Issue(sub, sid string, roles []string, now time.Time) (string, Claims, error) {
	if sub == "" || sid == "" {
		return "", Claims{}, errors.New("token: subject and session id are required")
	}
	iat := jwt.NewNumericDate(now)
	exp := jwt.NewNumericDate(now.Add(i.cfg.Lifetime))
	jti := secret.ID()
	t := jwt.NewWithClaims(jwt.SigningMethodEdDSA, wireClaims{
		SessionID: sid,
		Roles:     roles,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    i.cfg.Issuer,
			Subject:   sub,
			Audience:  jwt.ClaimStrings{i.cfg.Audience},
			ExpiresAt: exp,
			NotBefore: iat,
			IssuedAt:  iat,
			ID:        jti,
		},
	})
	t.Header["kid"] = i.cfg.Signing.ID
	signed, err := t.SignedString(i.cfg.Signing.Private)
	if err != nil {
		return "", Claims{}, fmt.Errorf("token: sign: %w", err)
	}
	return signed, Claims{Subject: sub, SessionID: sid, Roles: roles, ID: jti, IssuedAt: iat.Time, ExpiresAt: exp.Time}, nil
}

// Verify checks raw at time now and returns its claims. It returns ErrExpired for a
// token that was genuine but is out of date, and ErrInvalid for everything else.
func (i *Issuer) Verify(raw string, now time.Time) (Claims, error) {
	if raw == "" || len(raw) > maxTokenBytes {
		return Claims{}, ErrInvalid
	}
	var wc wireClaims
	_, err := jwt.NewParser(append(i.opts[:len(i.opts):len(i.opts)], jwt.WithTimeFunc(func() time.Time { return now }))...).ParseWithClaims(raw, &wc, i.keyFor)
	switch {
	case errors.Is(err, jwt.ErrTokenExpired):
		return Claims{}, ErrExpired
	case err != nil:
		return Claims{}, ErrInvalid
	case wc.Subject == "" || wc.SessionID == "" || wc.ID == "" || wc.IssuedAt == nil || wc.ExpiresAt == nil:
		return Claims{}, ErrInvalid
	}
	return Claims{Subject: wc.Subject, SessionID: wc.SessionID, Roles: wc.Roles, ID: wc.ID, IssuedAt: wc.IssuedAt.Time, ExpiresAt: wc.ExpiresAt.Time}, nil
}

// keyFor picks the verification key by the kid header. An unknown or missing kid is an error.
func (i *Issuer) keyFor(t *jwt.Token) (any, error) {
	kid, _ := t.Header["kid"].(string)
	if key, ok := i.keys[kid]; ok {
		return key, nil
	}
	return nil, errors.New("unknown key id")
}
