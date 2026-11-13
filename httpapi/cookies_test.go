package httpapi_test

import (
	"bytes"
	"context"
	auth "github.com/Aniket-Rathour/auth-module"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/Aniket-Rathour/auth-module/httpapi"
	"github.com/Aniket-Rathour/auth-module/httpauth"
)

func slog_(b *bytes.Buffer) *slog.Logger { return slog.New(slog.NewTextHandler(b, nil)) }

// cookieRig is a rig in cookie mode, with a tiny cookie jar.
type cookieRig struct {
	*rig
	jar map[string]*http.Cookie
}

func newCookieRig(t *testing.T) *cookieRig {
	t.Helper()
	csrf, err := httpauth.NewCSRF(httpauth.CSRFConfig{Secret: []byte(strings.Repeat("s", 32)), Secure: true})
	if err != nil {
		t.Fatal(err)
	}
	cookies := httpauth.DefaultCookies()
	return &cookieRig{rig: newRig(t, func(c *httpapi.Config) { c.Cookies, c.CSRF = &cookies, csrf }), jar: map[string]*http.Cookie{}}
}

func (c *cookieRig) store(res resp) {
	for _, ck := range res.Result().Cookies() {
		if ck.MaxAge < 0 || ck.Value == "" {
			delete(c.jar, ck.Name)
		} else {
			c.jar[ck.Name] = ck
		}
	}
}

func (c *cookieRig) send(method, path string, body any, mods ...func(*http.Request)) resp {
	c.t.Helper()
	all := append([]func(*http.Request){func(r *http.Request) {
		for _, ck := range c.jar {
			// A browser sends the refresh cookie only to its own path.
			if ck.Path != "/" && !strings.HasPrefix(path, ck.Path) {
				continue
			}
			r.AddCookie(&http.Cookie{Name: ck.Name, Value: ck.Value})
		}
	}}, mods...)
	res := c.do(method, path, body, all...)
	c.store(res)
	return res
}

func csrfHeader(tok string) func(*http.Request) {
	return func(r *http.Request) { r.Header.Set("X-CSRF-Token", tok) }
}

func TestCookieModeKeepsTokensOutOfTheBodyAndInHardenedCookies(t *testing.T) {
	c := newCookieRig(t)
	c.signUp(mail)
	res := c.send("POST", "/auth/login", map[string]string{"email": mail, "password": pw})
	if res.Code != 200 {
		t.Fatalf("%d %s", res.Code, res.Body)
	}
	body := res.json()
	if body["access_token"] != nil || body["refresh_token"] != nil || body["csrf_token"] == "" || body["csrf_token"] == nil {
		t.Fatalf("body %s", res.Body)
	}
	byName := map[string]*http.Cookie{}
	for _, ck := range res.Result().Cookies() {
		byName[ck.Name] = ck
	}
	for _, n := range []string{"__Host-access", "__Secure-refresh"} {
		ck := byName[n]
		if ck == nil || !ck.HttpOnly || !ck.Secure || ck.SameSite != http.SameSiteStrictMode {
			t.Errorf("%s: %+v", n, ck)
		}
	}
	if byName["__Secure-refresh"].Path != "/auth" || byName["__Host-access"].Path != "/" {
		t.Error("cookie paths")
	}
	if ck := byName["csrf_token"]; ck == nil || ck.HttpOnly {
		t.Errorf("the CSRF cookie must be readable by scripts: %+v", ck)
	}

	if me := c.send("GET", "/auth/me", nil); me.Code != 200 {
		t.Fatalf("me with cookies: %d %s", me.Code, me.Body)
	}
}

func TestCookieModeRequiresACSRFTokenForStateChanges(t *testing.T) {
	c := newCookieRig(t)
	c.signUp(mail)
	csrf := c.send("POST", "/auth/login", map[string]string{"email": mail, "password": pw}).json()["csrf_token"].(string)
	change := map[string]string{"current_password": pw, "new_password": newPW}

	if res := c.send("POST", "/auth/password/change", change); res.Code != 403 || res.errCode() != "forbidden" {
		t.Errorf("no CSRF header: %d %s", res.Code, res.Body)
	}
	if res := c.send("POST", "/auth/password/change", change, csrfHeader("forged.token")); res.Code != 403 {
		t.Errorf("forged CSRF token: %d", res.Code)
	}
	if res := c.send("POST", "/auth/password/change", change, csrfHeader(csrf), func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") }); res.Code != 403 {
		t.Errorf("foreign origin: %d", res.Code)
	}
	if res := c.send("POST", "/auth/password/change", change, csrfHeader(csrf), func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }); res.Code != 403 {
		t.Errorf("cross-site fetch: %d", res.Code)
	}
	if res := c.send("POST", "/auth/password/change", change, csrfHeader(csrf)); res.Code != 204 {
		t.Errorf("correct request refused: %d %s", res.Code, res.Body)
	}
}

func TestCookieModeChecksTheOriginOfPublicRoutes(t *testing.T) {
	c := newCookieRig(t)
	c.signUp(mail)
	good := map[string]string{"email": mail, "password": pw}
	for name, mod := range map[string]func(*http.Request){
		"foreign origin": func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") },
		"cross-site":     func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") },
	} {
		if res := c.send("POST", "/auth/login", good, mod); res.Code != 403 {
			t.Errorf("login with %s: %d (a hostile page could log the victim in as someone else)", name, res.Code)
		}
		if res := c.send("POST", "/auth/register", map[string]string{"email": "x@example.com", "password": pw}, mod); res.Code != 403 {
			t.Errorf("register with %s: %d", name, res.Code)
		}
	}
	if len(c.jar) != 0 {
		t.Error("a refused login set cookies")
	}
	if res := c.send("POST", "/auth/login", good, func(r *http.Request) { r.Header.Set("Origin", "http://"+r.Host) }); res.Code != 200 {
		t.Errorf("same-origin login: %d", res.Code)
	}
}

func TestCookieModeRefreshLogoutAndDeadCookies(t *testing.T) {
	c := newCookieRig(t)
	c.signUp(mail)
	c.send("POST", "/auth/login", map[string]string{"email": mail, "password": pw})
	oldRefresh := c.jar["__Secure-refresh"].Value

	if res := c.send("POST", "/auth/refresh", nil, func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }); res.Code != 403 {
		t.Errorf("cross-site refresh: %d", res.Code)
	}
	res := c.send("POST", "/auth/refresh", nil)
	if res.Code != 200 || res.json()["refresh_token"] != nil || c.jar["__Secure-refresh"].Value == oldRefresh {
		t.Fatalf("refresh: %d %s", res.Code, res.Body)
	}
	if me := c.send("GET", "/auth/me", nil); me.Code != 200 {
		t.Errorf("me after refresh: %d", me.Code)
	}

	// Replaying the old refresh cookie is reuse: the answer is the generic 401 and the cookies are cleared.
	c.jar["__Secure-refresh"] = &http.Cookie{Name: "__Secure-refresh", Value: oldRefresh, Path: "/auth"}
	res = c.send("POST", "/auth/refresh", nil)
	if res.Code != 401 || res.errCode() != "invalid_token" {
		t.Fatalf("reuse: %d %s", res.Code, res.Body)
	}
	if len(c.jar) != 1 { // only the (script-readable) CSRF cookie is left; both token cookies were cleared
		t.Errorf("cookies after a failed refresh: %v", c.jar)
	}
	if res := c.send("POST", "/auth/refresh", nil); res.Code != 401 {
		t.Errorf("refresh without a cookie: %d", res.Code)
	}

	// Logout clears the cookies and ends the session.
	c2 := newCookieRig(t)
	c2.signUp(mail)
	csrf := c2.send("POST", "/auth/login", map[string]string{"email": mail, "password": pw}).json()["csrf_token"].(string)
	if res := c2.send("POST", "/auth/logout", nil, csrfHeader(csrf)); res.Code != 204 {
		t.Fatalf("logout: %d %s", res.Code, res.Body)
	}
	if _, ok := c2.jar["__Host-access"]; ok {
		t.Error("the access cookie survived logout")
	}
	if me := c2.send("GET", "/auth/me", nil); me.Code != 401 {
		t.Errorf("me after logout: %d", me.Code)
	}
}

func TestCookieModeStillAcceptsBearerTokens(t *testing.T) {
	c := newCookieRig(t)
	c.signUp(mail)
	c.send("POST", "/auth/login", map[string]string{"email": mail, "password": pw})
	// A bearer-token client (no cookies, no CSRF token) is not subject to CSRF.
	tk, err := c.svc.Login(ctx(), mail, pw, client())
	if err != nil {
		t.Fatal(err)
	}
	res := c.do("POST", "/auth/logout", nil, bearer(tk.AccessToken))
	if res.Code != 204 {
		t.Errorf("bearer logout: %d %s", res.Code, res.Body)
	}
}

func ctx() context.Context    { return context.Background() }
func client() auth.ClientInfo { return auth.ClientInfo{IP: "203.0.113.9"} }
