package httpauth

import (
	"errors"
	"net/http"
	"strings"
	"time"

	auth "github.com/Aniket-Rathour/auth-module"
)

// CookieConfig describes how the token cookies are set. Both cookies are always HttpOnly,
// so scripts on the page (and so any injected script) cannot read them.
type CookieConfig struct {
	AccessName  string        // default "__Host-access"
	RefreshName string        // default "__Secure-refresh"
	RefreshPath string        // where the refresh cookie is sent; default "/auth". The access cookie uses "/".
	Domain      string        // leave empty: host-only cookies are safest
	SameSite    http.SameSite // SameSiteLaxMode or SameSiteStrictMode; default Strict
	// AllowInsecure permits Secure=false for local development over plain http. Never set it in production.
	AllowInsecure bool
}

// DefaultCookies returns the recommended settings.
func DefaultCookies() CookieConfig {
	return CookieConfig{AccessName: "__Host-access", RefreshName: "__Secure-refresh", RefreshPath: "/auth", SameSite: http.SameSiteStrictMode}
}

// Validate checks the settings, so a mistake fails at startup.
func (c CookieConfig) Validate() error {
	var errs []error
	if c.SameSite != http.SameSiteLaxMode && c.SameSite != http.SameSiteStrictMode {
		errs = append(errs, errors.New("httpauth: cookie SameSite must be Lax or Strict (None sends the cookie from other sites)"))
	}
	if c.AccessName == "" || c.RefreshName == "" {
		errs = append(errs, errors.New("httpauth: cookie names are required"))
	}
	if !strings.HasPrefix(c.RefreshPath, "/") {
		errs = append(errs, errors.New("httpauth: RefreshPath must start with /"))
	}
	if c.Domain != "" && strings.HasPrefix(c.AccessName, "__Host-") {
		errs = append(errs, errors.New("httpauth: a __Host- cookie cannot have a Domain"))
	}
	return errors.Join(errs...)
}

// secure is true unless local development was explicitly allowed.
func (c CookieConfig) secure() bool { return !c.AllowInsecure }

// name drops the __Host-/__Secure- prefixes in insecure development mode, where browsers would ignore the cookie.
func (c CookieConfig) name(n string) string {
	if c.secure() {
		return n
	}
	return strings.TrimPrefix(strings.TrimPrefix(n, "__Host-"), "__Secure-")
}

// AccessCookieName is the name Authenticate should read (Options.AccessCookie).
func (c CookieConfig) AccessCookieName() string { return c.name(c.AccessName) }

// RefreshCookieName is the name the refresh cookie is set under.
func (c CookieConfig) RefreshCookieName() string { return c.name(c.RefreshName) }

// SetTokens sets the access and refresh cookies from a login or refresh result.
func (c CookieConfig) SetTokens(w http.ResponseWriter, t auth.Tokens) {
	c.set(w, c.name(c.AccessName), t.AccessToken, "/", t.AccessExpiresAt)
	c.set(w, c.name(c.RefreshName), t.RefreshToken, c.RefreshPath, t.RefreshExpiresAt)
}

// Clear removes both cookies (logout).
func (c CookieConfig) Clear(w http.ResponseWriter) {
	gone := time.Unix(0, 0)
	c.set(w, c.name(c.AccessName), "", "/", gone)
	c.set(w, c.name(c.RefreshName), "", c.RefreshPath, gone)
}

func (c CookieConfig) set(w http.ResponseWriter, name, value, path string, expires time.Time) {
	ck := &http.Cookie{Name: name, Value: value, Path: path, Domain: c.Domain, Expires: expires, HttpOnly: true, Secure: c.secure(), SameSite: c.SameSite}
	if value == "" {
		ck.MaxAge = -1
	}
	http.SetCookie(w, ck)
}
