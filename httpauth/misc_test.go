package httpauth_test

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	auth "github.com/Aniket-Rathour/auth-module"
	"github.com/Aniket-Rathour/auth-module/httpauth"
)

func TestCookieConfigValidation(t *testing.T) {
	if err := httpauth.DefaultCookies().Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*httpauth.CookieConfig){
		"SameSite None":       func(c *httpauth.CookieConfig) { c.SameSite = http.SameSiteNoneMode },
		"SameSite unset":      func(c *httpauth.CookieConfig) { c.SameSite = 0 },
		"no names":            func(c *httpauth.CookieConfig) { c.AccessName = "" },
		"relative path":       func(c *httpauth.CookieConfig) { c.RefreshPath = "auth" },
		"__Host- with Domain": func(c *httpauth.CookieConfig) { c.Domain = "example.com" },
	} {
		c := httpauth.DefaultCookies()
		mutate(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestTokenCookiesAreHardened(t *testing.T) {
	exp := time.Now().Add(time.Hour)
	rec := httptest.NewRecorder()
	httpauth.DefaultCookies().SetTokens(rec, auth.Tokens{AccessToken: "acc", AccessExpiresAt: exp, RefreshToken: "ref", RefreshExpiresAt: exp})
	got := map[string]*http.Cookie{}
	for _, c := range rec.Result().Cookies() {
		got[c.Name] = c
	}
	access, refresh := got["__Host-access"], got["__Secure-refresh"]
	if access == nil || refresh == nil {
		t.Fatalf("cookies: %v", got)
	}
	for _, c := range []*http.Cookie{access, refresh} {
		if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode || c.Domain != "" {
			t.Errorf("%s: %+v", c.Name, c)
		}
	}
	if access.Path != "/" || refresh.Path != "/auth" {
		t.Errorf("paths: %q %q (the refresh token must only travel to the refresh route)", access.Path, refresh.Path)
	}
}

func TestClearCookiesExpiresBoth(t *testing.T) {
	rec := httptest.NewRecorder()
	httpauth.DefaultCookies().Clear(rec)
	cs := rec.Result().Cookies()
	if len(cs) != 2 {
		t.Fatalf("%d cookies", len(cs))
	}
	for _, c := range cs {
		if c.Value != "" || c.MaxAge >= 0 {
			t.Errorf("%s not cleared: %+v", c.Name, c)
		}
	}
}

func TestInsecureDevModeDropsPrefixesSoBrowsersAcceptTheCookies(t *testing.T) {
	c := httpauth.DefaultCookies()
	c.AllowInsecure = true
	rec := httptest.NewRecorder()
	c.SetTokens(rec, auth.Tokens{AccessToken: "a", RefreshToken: "r"})
	for _, ck := range rec.Result().Cookies() {
		if ck.Secure || strings.HasPrefix(ck.Name, "__") || !ck.HttpOnly {
			t.Errorf("%+v", ck)
		}
	}
	if c.AccessCookieName() != "access" {
		t.Errorf("name %q", c.AccessCookieName())
	}
	if httpauth.DefaultCookies().AccessCookieName() != "__Host-access" {
		t.Error("production name changed")
	}
}

func TestSecurityHeadersAppearOnEveryResponse(t *testing.T) {
	h := httpauth.Headers(httpauth.HeaderOptions{HSTS: true})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", 500)
	}))
	rec := get(h, "", "")
	want := map[string]string{
		"Strict-Transport-Security":    "max-age=63072000; includeSubDomains",
		"X-Content-Type-Options":       "nosniff",
		"X-Frame-Options":              "DENY",
		"Referrer-Policy":              "no-referrer",
		"Cache-Control":                "no-store",
		"Cross-Origin-Resource-Policy": "same-origin",
	}
	for k, v := range want {
		if got := rec.Header().Get(k); got != v {
			t.Errorf("%s = %q", k, got)
		}
	}
	if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Error("CSP missing frame-ancestors")
	}
	off := get(httpauth.Headers(httpauth.HeaderOptions{})(okHandler()), "", "")
	if off.Header().Get("Strict-Transport-Security") != "" {
		t.Error("HSTS set although disabled")
	}
}

func newCORS(t *testing.T, cfg httpauth.CORSConfig) http.Handler {
	t.Helper()
	c, err := httpauth.NewCORS(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return c.Middleware(okHandler2())
}

func okHandler2() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
}

func TestCORSRefusesUnsafeConfig(t *testing.T) {
	bad := []httpauth.CORSConfig{
		{},
		{AllowedOrigins: []string{"*"}},
		{AllowedOrigins: []string{"*"}, AllowCredentials: true},
		{AllowedOrigins: []string{"https://*.example.com"}},
		{AllowedOrigins: []string{"https://app.example.com/path"}},
		{AllowedOrigins: []string{"app.example.com"}},
		{AllowedOrigins: []string{"ftp://app.example.com"}},
		{AllowedOrigins: []string{"null"}},
	}
	for i, cfg := range bad {
		if _, err := httpauth.NewCORS(cfg); err == nil {
			t.Errorf("case %d accepted: %+v", i, cfg)
		}
	}
}

func TestCORSEchoesOnlyAllowedOrigins(t *testing.T) {
	h := newCORS(t, httpauth.CORSConfig{AllowedOrigins: []string{"https://app.example.com"}, AllowCredentials: true})

	req := httptest.NewRequest("GET", "/x", nil)
	req.Header.Set("Origin", "https://app.example.com")
	rec := do(h, req)
	if rec.Header().Get("Access-Control-Allow-Origin") != "https://app.example.com" || rec.Header().Get("Access-Control-Allow-Credentials") != "true" {
		t.Errorf("allowed origin: %v", rec.Header())
	}
	if !strings.Contains(rec.Header().Get("Vary"), "Origin") {
		t.Error("Vary: Origin missing, so caches could serve one origin's answer to another")
	}
	for _, origin := range []string{"https://evil.example", "null", "https://app.example.com.evil.example", "http://app.example.com", ""} {
		req := httptest.NewRequest("GET", "/x", nil)
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		rec := do(h, req)
		if rec.Header().Get("Access-Control-Allow-Origin") != "" || rec.Header().Get("Access-Control-Allow-Credentials") != "" {
			t.Errorf("origin %q got CORS headers: %v", origin, rec.Header())
		}
	}
}

func TestCORSPreflight(t *testing.T) {
	h := newCORS(t, httpauth.CORSConfig{AllowedOrigins: []string{"https://app.example.com"}, AllowCredentials: true, MaxAge: 10 * time.Minute})
	pre := func(origin string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("OPTIONS", "/x", nil)
		r.Header.Set("Origin", origin)
		r.Header.Set("Access-Control-Request-Method", "POST")
		return do(h, r)
	}
	rec := pre("https://app.example.com")
	if rec.Code != 204 || !strings.Contains(rec.Header().Get("Access-Control-Allow-Methods"), "POST") ||
		!strings.Contains(rec.Header().Get("Access-Control-Allow-Headers"), "X-CSRF-Token") || rec.Header().Get("Access-Control-Max-Age") != "600" {
		t.Errorf("preflight: %d %v", rec.Code, rec.Header())
	}
	if bad := pre("https://evil.example"); bad.Code != 403 || bad.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("hostile preflight: %d %v", bad.Code, bad.Header())
	}
}

func TestAccessLogRecordsTheBasicsAndNothingSecret(t *testing.T) {
	var buf strings.Builder
	h := httpauth.AccessLog(slog.New(slog.NewJSONHandler(&buf, nil)))(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusTeapot)
		_, _ = w.Write([]byte("short and stout"))
	}))
	body := `{"email":"alice@example.com","password":"correct horse battery staple"}`
	req := httptest.NewRequest("POST", "/auth/reset/q3Zr9mYk2vJp0xWc7LtBn5HdA8sUe1GfXoIiKaQzTMY?token=URLSECRET&next=/home", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer HEADERSECRET1234")
	req.AddCookie(&http.Cookie{Name: "__Host-access", Value: "COOKIESECRET"})
	req.RemoteAddr = "203.0.113.9:51234"
	do(h, req)

	log := buf.String()
	for _, secret := range []string{"alice", "correct horse", "URLSECRET", "next=", "HEADERSECRET", "COOKIESECRET", "q3Zr9mYk2vJp0xWc7LtBn5HdA8sUe1GfXoIiKaQzTMY"} {
		if strings.Contains(log, secret) {
			t.Errorf("access log contains %q: %s", secret, log)
		}
	}
	for _, want := range []string{`"method":"POST"`, `"status":418`, `"bytes":15`, `"ip":"203.0.113.9"`, `"path":"/auth/reset/[REDACTED]"`} {
		if !strings.Contains(log, want) {
			t.Errorf("missing %s in %s", want, log)
		}
	}
}

func TestClientIPTrustsProxyHeadersOnlyFromTrustedProxies(t *testing.T) {
	trusted, err := httpauth.ParseTrustedProxies([]string{"10.0.0.0/8", "203.0.113.7", "::1", ""})
	if err != nil {
		t.Fatal(err)
	}
	find := httpauth.ClientIP(trusted)
	none := httpauth.ClientIP(nil)
	cases := []struct {
		name, remote, xff string
		resolver          func(*http.Request) string
		want              string
	}{
		{"direct client, no proxy configured", "198.51.100.5:4000", "", none, "198.51.100.5"},
		{"header ignored when no proxy is trusted", "198.51.100.5:4000", "1.2.3.4", none, "198.51.100.5"},
		{"header ignored from an untrusted peer", "198.51.100.5:4000", "1.2.3.4", find, "198.51.100.5"},
		{"trusted proxy, one hop", "10.1.2.3:4000", "198.51.100.9", find, "198.51.100.9"},
		{"trusted proxy chain", "10.1.2.3:4000", "198.51.100.9, 10.9.9.9", find, "198.51.100.9"},
		{"client-forged entries on the left are not used", "10.1.2.3:4000", "6.6.6.6, 198.51.100.9", find, "198.51.100.9"},
		{"a single trusted address, not a range", "203.0.113.7:4000", "198.51.100.9", find, "198.51.100.9"},
		{"garbage entries are skipped", "10.1.2.3:4000", "198.51.100.9, not-an-ip, , 10.0.0.2", find, "198.51.100.9"},
		{"all hops trusted: fall back to the peer", "10.1.2.3:4000", "10.0.0.5", find, "10.1.2.3"},
		{"no header from a trusted proxy", "10.1.2.3:4000", "", find, "10.1.2.3"},
		{"ipv6 peer", "[2001:db8::1]:4000", "", find, "2001:db8::1"},
		{"ipv4-mapped ipv6 is unmapped", "[::ffff:10.1.2.3]:4000", "198.51.100.9", find, "198.51.100.9"},
		{"no port", "198.51.100.5", "", none, "198.51.100.5"},
	}
	for _, c := range cases {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c.remote
		if c.xff != "" {
			r.Header.Set("X-Forwarded-For", c.xff)
		}
		if got := c.resolver(r); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "10.1.2.3:1"
	r.Header.Add("X-Forwarded-For", "6.6.6.6")
	r.Header.Add("X-Forwarded-For", "198.51.100.9")
	if got := find(r); got != "198.51.100.9" {
		t.Errorf("repeated header lines: %q", got)
	}
	if _, err := httpauth.ParseTrustedProxies([]string{"not-an-ip"}); err == nil {
		t.Error("bad proxy address accepted")
	}
}
