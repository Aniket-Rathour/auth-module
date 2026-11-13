package httpauth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strings"
)

// CSRFConfig configures CSRF protection for cookie-authenticated requests.
type CSRFConfig struct {
	Secret         []byte   // at least 32 random bytes; keep it as secret as a signing key
	CookieName     string   // default "csrf_token"
	HeaderName     string   // default "X-CSRF-Token"
	Secure         bool     // set the cookie Secure (always true outside local development)
	AllowedOrigins []string // exact origins such as "https://app.example.com"; empty means "same host as the request"
}

// CSRF protects state-changing routes that authenticate by cookie. Bearer-token requests
// need no CSRF protection (a browser never attaches an Authorization header by itself),
// so they are skipped.
//
// Three checks apply to POST, PUT, PATCH and DELETE:
//  1. Double submit: the X-CSRF-Token header must equal the CSRF cookie.
//  2. The token is signed (HMAC-SHA256) and bound to the caller's session id, so a token
//     planted by an attacker, or taken from another session, does not verify.
//  3. Browser hints: a cross-site Sec-Fetch-Site or an Origin that is not allowed is refused.
//
// SameSite cookies are the first line of defence; this is the second.
type CSRF struct {
	cfg CSRFConfig
}

// NewCSRF validates cfg and fills in defaults.
func NewCSRF(cfg CSRFConfig) (*CSRF, error) {
	if len(cfg.Secret) < 32 {
		return nil, errors.New("httpauth: CSRF secret must be at least 32 bytes")
	}
	if cfg.CookieName == "" {
		cfg.CookieName = "csrf_token"
	}
	if cfg.HeaderName == "" {
		cfg.HeaderName = "X-CSRF-Token"
	}
	for _, o := range cfg.AllowedOrigins {
		if _, err := parseOrigin(o); err != nil {
			return nil, err
		}
	}
	return &CSRF{cfg: cfg}, nil
}

// Issue creates a token for the session, sets it in a cookie that scripts can read (it
// is not a secret from the page, only from other sites), and returns it. Call it when a
// session starts, and return the token to the page so it can send it back in the header.
func (c *CSRF) Issue(w http.ResponseWriter, sessionID string) string {
	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce)
	n := base64.RawURLEncoding.EncodeToString(nonce)
	tok := n + "." + c.mac(sessionID, n)
	http.SetCookie(w, &http.Cookie{
		Name: c.cfg.CookieName, Value: tok, Path: "/",
		Secure: c.cfg.Secure, HttpOnly: false, SameSite: http.SameSiteStrictMode,
	})
	return tok
}

func (c *CSRF) mac(sessionID, nonce string) string {
	m := hmac.New(sha256.New, c.cfg.Secret)
	m.Write([]byte("csrf|" + sessionID + "|" + nonce))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// Protect enforces the checks. It must run after Authenticate: it needs the session id.
func (c *CSRF) Protect(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if safeMethod(r.Method) || !authenticatedViaCookie(r.Context()) {
			next.ServeHTTP(w, r)
			return
		}
		p, err := PrincipalFrom(r.Context())
		if err != nil || !c.valid(r, p.SessionID) {
			writeError(w, http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// CheckRequestOrigin applies only the browser-hint checks (a cross-site Sec-Fetch-Site or an
// Origin that is not allowed is refused). Use it on cookie-based routes that have no session
// yet, where there is no token to check: login, register, refresh. With SameSite=Strict cookies
// it is the defence against a hostile page making the browser call them.
func (c *CSRF) CheckRequestOrigin(r *http.Request) bool {
	if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
		return false
	}
	if o := r.Header.Get("Origin"); o != "" && !c.originAllowed(o, r.Host) {
		return false
	}
	return true
}

func (c *CSRF) valid(r *http.Request, sessionID string) bool {
	if !c.CheckRequestOrigin(r) {
		return false
	}
	header := r.Header.Get(c.cfg.HeaderName)
	cookie, err := r.Cookie(c.cfg.CookieName)
	if err != nil || header == "" || subtle.ConstantTimeCompare([]byte(header), []byte(cookie.Value)) != 1 {
		return false
	}
	nonce, mac, ok := strings.Cut(header, ".")
	return ok && hmac.Equal([]byte(mac), []byte(c.mac(sessionID, nonce)))
}

func (c *CSRF) originAllowed(origin, host string) bool {
	if len(c.cfg.AllowedOrigins) == 0 {
		u, err := url.Parse(origin)
		return err == nil && u.Host == host
	}
	for _, a := range c.cfg.AllowedOrigins {
		if origin == a {
			return true
		}
	}
	return false
}

func safeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions || m == http.MethodTrace
}

// parseOrigin accepts only scheme://host[:port]: no path, query, user info or wildcard.
func parseOrigin(o string) (string, error) {
	u, err := url.Parse(o)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.Path != "" ||
		u.RawQuery != "" || u.Fragment != "" || u.User != nil || strings.Contains(o, "*") {
		return "", errors.New("httpauth: " + o + " is not an origin like https://app.example.com")
	}
	return o, nil
}
