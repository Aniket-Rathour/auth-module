// Package password hashes and checks passwords with Argon2id.
//
// A hash is stored as one self-describing string (PHC format):
//
//	$argon2id$v=19$m=65536,t=3,p=2$<salt>$<key>
//
// The parameters travel with the hash, so they can be raised later: old hashes keep
// verifying and Hasher.NeedsRehash tells the caller to upgrade them at next login.
package password

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Params are the Argon2id cost settings.
type Params struct {
	Memory  uint32 // KiB
	Time    uint32 // passes
	Threads uint8
	SaltLen uint32 // bytes
	KeyLen  uint32 // bytes
}

// Recommended is the default: 64 MiB, 3 passes, 2 lanes. It takes roughly 50 to 150 ms
// on a server core. Measure on your own hardware and raise it if you can afford to.
var Recommended = Params{Memory: 64 * 1024, Time: 3, Threads: 2, SaltLen: 16, KeyLen: 32}

// Floor is the weakest setting New accepts: the OWASP minimum for Argon2id
// (19 MiB, 2 passes, 1 lane).
var Floor = Params{Memory: 19 * 1024, Time: 2, Threads: 1, SaltLen: 16, KeyLen: 32}

// Upper limits. They stop a tampered hash string from asking for gigabytes of memory.
const (
	maxMemory  = 256 * 1024 // KiB
	maxTime    = 10
	maxThreads = 16
	maxKeyLen  = 64
	maxSaltLen = 64

	// MaxPasswordBytes is the longest password Hash and Verify will touch. Policy caps
	// passwords far lower; this is the backstop for callers that skip the policy.
	MaxPasswordBytes = 1024
)

var (
	// ErrEmpty is returned when asked to hash an empty password.
	ErrEmpty = errors.New("password: empty password")
	// ErrTooLong is returned when a password exceeds MaxPasswordBytes.
	ErrTooLong = errors.New("password: password too long")
	// ErrWeakParams is returned by New when the cost settings are below Floor or above the limits.
	ErrWeakParams = errors.New("password: argon2 parameters out of range")
)

// Hasher hashes and verifies passwords with fixed parameters. It is safe for concurrent use.
type Hasher struct {
	p     Params
	dummy string
}

// New returns a Hasher. It refuses parameters below Floor, so a weak setting fails at
// startup instead of quietly protecting nothing.
func New(p Params) (*Hasher, error) {
	switch {
	case p.Memory < Floor.Memory || p.Memory > maxMemory,
		p.Time < Floor.Time || p.Time > maxTime,
		p.Threads < Floor.Threads || p.Threads > maxThreads,
		p.SaltLen < Floor.SaltLen || p.SaltLen > maxSaltLen,
		p.KeyLen < Floor.KeyLen || p.KeyLen > maxKeyLen:
		return nil, fmt.Errorf("%w: got m=%d t=%d p=%d salt=%d key=%d", ErrWeakParams, p.Memory, p.Time, p.Threads, p.SaltLen, p.KeyLen)
	}
	h := &Hasher{p: p}
	d, err := h.Hash("a password nobody has, used only to burn the same time")
	if err != nil {
		return nil, err
	}
	h.dummy = d
	return h, nil
}

// Hash returns the encoded Argon2id hash of pw, with a fresh random salt.
func (h *Hasher) Hash(pw string) (string, error) {
	if pw == "" {
		return "", ErrEmpty
	}
	if len(pw) > MaxPasswordBytes {
		return "", ErrTooLong
	}
	salt := make([]byte, h.p.SaltLen)
	_, _ = rand.Read(salt)
	return encode(h.p, salt, argon2.IDKey([]byte(pw), salt, h.p.Time, h.p.Memory, h.p.Threads, h.p.KeyLen)), nil
}

// Verify reports whether pw matches encoded. Anything wrong with encoded (not Argon2id,
// edited, truncated, absurd parameters) is a plain false: callers get one answer.
// The key comparison takes the same time whether the first byte or the last differs.
func (h *Hasher) Verify(pw, encoded string) bool {
	if pw == "" || len(pw) > MaxPasswordBytes {
		return false
	}
	p, salt, key, ok := decode(encoded)
	if !ok {
		return false
	}
	got := argon2.IDKey([]byte(pw), salt, p.Time, p.Memory, p.Threads, uint32(len(key)))
	return subtle.ConstantTimeCompare(got, key) == 1
}

// NeedsRehash reports whether encoded was made with different parameters than this
// Hasher uses. After a successful login, hash the password again and store the result.
func (h *Hasher) NeedsRehash(encoded string) bool {
	p, _, _, ok := decode(encoded)
	return !ok || p != h.p
}

// Dummy spends the time of one verification and returns nothing. Call it when the account
// does not exist, so that "no such user" and "wrong password" take the same time.
func (h *Hasher) Dummy(pw string) {
	h.Verify(pw, h.dummy)
}

func encode(p Params, salt, key []byte) string {
	b64 := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, p.Memory, p.Time, p.Threads, b64.EncodeToString(salt), b64.EncodeToString(key))
}

// decode parses and range-checks an encoded hash. The base64 is read strictly, so a
// string with stray trailing bits is rejected rather than quietly accepted.
func decode(s string) (p Params, salt, key []byte, ok bool) {
	parts := strings.Split(s, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != "v="+strconv.Itoa(argon2.Version) {
		return p, nil, nil, false
	}
	kv := strings.Split(parts[3], ",")
	if len(kv) != 3 {
		return p, nil, nil, false
	}
	m, okM := number(kv[0], "m=", 32)
	t, okT := number(kv[1], "t=", 32)
	th, okP := number(kv[2], "p=", 8)
	if !okM || !okT || !okP {
		return p, nil, nil, false
	}
	b64 := base64.RawStdEncoding.Strict()
	salt, err1 := b64.DecodeString(parts[4])
	key, err2 := b64.DecodeString(parts[5])
	if err1 != nil || err2 != nil {
		return p, nil, nil, false
	}
	p = Params{Memory: uint32(m), Time: uint32(t), Threads: uint8(th), SaltLen: uint32(len(salt)), KeyLen: uint32(len(key))}
	if p.Memory < 8*uint32(p.Threads) || p.Memory > maxMemory || p.Time < 1 || p.Time > maxTime ||
		p.Threads < 1 || p.Threads > maxThreads || len(salt) < 8 || len(salt) > maxSaltLen || len(key) < 16 || len(key) > maxKeyLen {
		return Params{}, nil, nil, false
	}
	return p, salt, key, true
}

func number(s, prefix string, bits int) (uint64, bool) {
	rest, found := strings.CutPrefix(s, prefix)
	if !found {
		return 0, false
	}
	n, err := strconv.ParseUint(rest, 10, bits)
	return n, err == nil
}
