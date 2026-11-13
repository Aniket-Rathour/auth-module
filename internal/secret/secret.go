// Package secret makes the random values the module hands out: ids and bearer tokens.
//
// Everything comes from crypto/rand. Since Go 1.24 crypto/rand.Read never returns an
// error (it crashes the program if the system has no randomness), so these functions
// have no error to forward and no way to silently return a predictable value.
package secret

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
)

// Token returns a 256-bit random token (base64url, 43 characters) and its SHA-256
// hash. The raw token goes to the user; only the hash is ever stored, so a database
// leak does not hand out working tokens.
func Token() (raw, hash string) {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	raw = base64.RawURLEncoding.EncodeToString(b)
	return raw, Hash(raw)
}

// Hash is the stored form of a raw token. SHA-256 is enough here because the input is
// 256 random bits; a slow password hash would add cost and no safety.
func Hash(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// ID returns a random 128-bit identifier (hex, 32 characters).
func ID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
