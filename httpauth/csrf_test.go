package httpauth_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	auth "github.com/Aniket-Rathour/auth-module"
	"github.com/Aniket-Rathour/auth-module/httpauth"
)

var csrfSecret = []byte("0123456789abcdef0123456789abcdef")

// csrfChain is Authenticate (cookie or bearer) then CSRF.Protect then the handler.
func csrfChain(t *testing.T, cfg httpauth.CSRFConfig) (http.Handler, *httpauth.CSRF) {
	t.Helper()
	if cfg.Secret == nil {
		cfg.Secret = csrfSecret
	}
	c, err := httpauth.NewCSRF(cfg)
	if err != nil {
		t.Fatal(err)
	}
	people := map[string]auth.Principal{"a": {UserID: "u1", SessionID: "s1"}, "b": {UserID: "u2", SessionID: "s2"}}
	return httpauth.Authenticate(stub{ok: people}, httpauth.Options{AccessCookie: "access"})(c.Protect(okHandler())), c
}

func issue(c *httpauth.CSRF, session string) (token string, cookie *http.Cookie) {
	rec := httptest.NewRecorder()
	token = c.Issue(rec, session)
	return token, rec.Result().Cookies()[0]
}

func post(method, token string, cookie *http.Cookie, tweak func(*http.Request)) *http.Request {
	r := httptest.NewRequest(method, "/x", nil)
	r.AddCookie(&http.Cookie{Name: "access", Value: "a"})
	if cookie != nil {
		r.AddCookie(cookie)
	}
	if token != "" {
		r.Header.Set("X-CSRF-Token", token)
	}
	if tweak != nil {
		tweak(r)
	}
	return r
}

func TestCSRFAcceptsMatchingSignedToken(t *testing.T) {
	h, c := csrfChain(t, httpauth.CSRFConfig{})
	tok, ck := issue(c, "s1")
	for _, m := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		if rec := do(h, post(m, tok, ck, nil)); rec.Code != 200 {
			t.Errorf("%s: %d", m, rec.Code)
		}
	}
}

func TestCSRFCookieIsReadableByScriptsButOtherwiseLockedDown(t *testing.T) {
	_, c := csrfChain(t, httpauth.CSRFConfig{Secure: true})
	_, ck := issue(c, "s1")
	if ck.HttpOnly || !ck.Secure || ck.SameSite != http.SameSiteStrictMode || ck.Path != "/" {
		t.Errorf("cookie attributes: %+v", ck)
	}
}

func TestCSRFRefusesStateChangesWithoutAValidToken(t *testing.T) {
	h, c := csrfChain(t, httpauth.CSRFConfig{})
	tok, ck := issue(c, "s1")
	otherTok, otherCk := issue(c, "s2") // a genuine token, for someone else's session
	forgedMAC := tok[:strings.Index(tok, ".")] + ".AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

	cases := map[string]*http.Request{
		"no header":                    post("POST", "", ck, nil),
		"no cookie":                    post("POST", tok, nil, nil),
		"neither":                      post("POST", "", nil, nil),
		"header differs":               post("POST", otherTok, ck, nil),
		"token of a different session": post("POST", otherTok, otherCk, nil),
		"forged signature":             post("POST", forgedMAC, &http.Cookie{Name: "csrf_token", Value: forgedMAC}, nil),
		"unsigned random":              post("POST", "abc", &http.Cookie{Name: "csrf_token", Value: "abc"}, nil),
		"attacker plants both":         post("POST", "x.y", &http.Cookie{Name: "csrf_token", Value: "x.y"}, nil),
		"cross-site fetch":             post("POST", tok, ck, func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }),
		"foreign origin":               post("POST", tok, ck, func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") }),
		"null origin":                  post("POST", tok, ck, func(r *http.Request) { r.Header.Set("Origin", "null") }),
	}
	for name, req := range cases {
		if rec := do(h, req); rec.Code != 403 || !strings.Contains(rec.Body.String(), `"forbidden"`) {
			t.Errorf("%s: %d %q", name, rec.Code, rec.Body)
		}
	}
}

func TestCSRFLeavesSafeMethodsAndBearerRequestsAlone(t *testing.T) {
	h, _ := csrfChain(t, httpauth.CSRFConfig{})
	for _, m := range []string{"GET", "HEAD", "OPTIONS"} {
		if rec := do(h, post(m, "", nil, nil)); rec.Code != 200 {
			t.Errorf("%s: %d", m, rec.Code)
		}
	}
	bearer := httptest.NewRequest("POST", "/x", nil)
	bearer.Header.Set("Authorization", "Bearer a")
	if rec := do(h, bearer); rec.Code != 200 {
		t.Errorf("bearer POST needs no CSRF token, got %d", rec.Code)
	}
	// ...but a bearer header does not excuse a request that really authenticates by cookie.
	cookieOnly := post("POST", "", nil, nil)
	if rec := do(h, cookieOnly); rec.Code != 403 {
		t.Errorf("cookie-authenticated POST without token: %d", rec.Code)
	}
}

func TestCSRFOriginRules(t *testing.T) {
	// Default: the Origin must match the request host.
	h, c := csrfChain(t, httpauth.CSRFConfig{})
	tok, ck := issue(c, "s1")
	same := post("POST", tok, ck, func(r *http.Request) { r.Header.Set("Origin", "http://"+r.Host) })
	if rec := do(h, same); rec.Code != 200 {
		t.Errorf("same-host origin: %d", rec.Code)
	}
	// With a list: exactly the listed origins.
	h, c = csrfChain(t, httpauth.CSRFConfig{AllowedOrigins: []string{"https://app.example.com"}})
	tok, ck = issue(c, "s1")
	ok := post("POST", tok, ck, func(r *http.Request) { r.Header.Set("Origin", "https://app.example.com") })
	bad := post("POST", tok, ck, func(r *http.Request) { r.Header.Set("Origin", "https://app.example.com.evil.example") })
	if do(h, ok).Code != 200 || do(h, bad).Code != 403 {
		t.Error("allowlist not applied exactly")
	}
}

func TestNewCSRFRefusesWeakConfig(t *testing.T) {
	if _, err := httpauth.NewCSRF(httpauth.CSRFConfig{Secret: []byte("short")}); err == nil {
		t.Error("short secret accepted")
	}
	if _, err := httpauth.NewCSRF(httpauth.CSRFConfig{Secret: csrfSecret, AllowedOrigins: []string{"*"}}); err == nil {
		t.Error("wildcard origin accepted")
	}
}

func TestCSRFTokensDifferEachTime(t *testing.T) {
	_, c := csrfChain(t, httpauth.CSRFConfig{})
	a, _ := issue(c, "s1")
	b, _ := issue(c, "s1")
	if a == b {
		t.Fatal("token repeated")
	}
}
