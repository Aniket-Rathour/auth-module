package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	auth "github.com/Aniket-Rathour/auth-module"
	"github.com/Aniket-Rathour/auth-module/authtest"
	"github.com/Aniket-Rathour/auth-module/httpapi"
	"github.com/Aniket-Rathour/auth-module/httpauth"
	"github.com/Aniket-Rathour/auth-module/token"
)

const (
	pw    = "correct horse battery staple"
	newPW = "a completely different passphrase"
	mail  = "alice@example.com"
)

var start = time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)

type failingUsers struct {
	*authtest.Users
	err error
}

func (f *failingUsers) ByEmail(ctx context.Context, email string) (auth.User, error) {
	if f.err != nil {
		return auth.User{}, f.err
	}
	return f.Users.ByEmail(ctx, email)
}

type rig struct {
	t        *testing.T
	h        http.Handler
	svc      *auth.Service
	users    *failingUsers
	sessions *authtest.Sessions
	mailer   *authtest.Mailer
	clock    *authtest.Clock
}

func newRig(t *testing.T, mod func(*httpapi.Config)) *rig {
	t.Helper()
	r := &rig{t: t, users: &failingUsers{Users: authtest.NewUsers()}, sessions: authtest.NewSessions(), mailer: authtest.NewMailer(), clock: authtest.NewClock(start)}
	key, _ := token.GenerateKey("k1")
	iss, err := token.NewIssuer(token.Config{Issuer: "i", Audience: "a", Lifetime: 10 * time.Minute, Leeway: 30 * time.Second, Signing: key})
	if err != nil {
		t.Fatal(err)
	}
	r.svc, err = auth.New(auth.Deps{Users: r.users, Sessions: r.sessions, Refresh: authtest.NewRefresh(), Tokens: authtest.NewTokens(), Mailer: r.mailer,
		Limiter: authtest.NewLimiter(r.clock, 5, 15*time.Minute), Hasher: authtest.NewHasher(), Access: iss}, auth.DefaultConfig(), auth.WithClock(r.clock))
	if err != nil {
		t.Fatal(err)
	}
	cfg := httpapi.Config{Service: r.svc}
	if mod != nil {
		mod(&cfg)
	}
	r.h, err = httpapi.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

type resp struct {
	*httptest.ResponseRecorder
}

func (r resp) json() map[string]any {
	var m map[string]any
	_ = json.Unmarshal(r.Body.Bytes(), &m)
	return m
}

func (r resp) errCode() string { s, _ := r.json()["error"].(string); return s }

func (r *rig) do(method, path string, body any, mods ...func(*http.Request)) resp {
	r.t.Helper()
	var rd *bytes.Reader
	switch b := body.(type) {
	case nil:
		rd = bytes.NewReader(nil)
	case string:
		rd = bytes.NewReader([]byte(b))
	default:
		raw, _ := json.Marshal(b)
		rd = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, path, rd)
	req.RemoteAddr = "203.0.113.9:5555"
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, m := range mods {
		if m != nil {
			m(req)
		}
	}
	rec := httptest.NewRecorder()
	r.h.ServeHTTP(rec, req)
	return resp{rec}
}

func bearer(tok string) func(*http.Request) {
	return func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+tok) }
}

func (r *rig) signUp(addr string) {
	r.t.Helper()
	if res := r.do("POST", "/auth/register", map[string]string{"email": addr, "password": pw}); res.Code != 202 {
		r.t.Fatalf("register: %d %s", res.Code, res.Body)
	}
	m := r.mailer.Of(authtest.KindVerify)
	if res := r.do("POST", "/auth/verify", map[string]string{"token": m[len(m)-1].Token}); res.Code != 204 {
		r.t.Fatalf("verify: %d %s", res.Code, res.Body)
	}
}

func (r *rig) login() resp {
	r.t.Helper()
	res := r.do("POST", "/auth/login", map[string]string{"email": mail, "password": pw})
	if res.Code != 200 {
		r.t.Fatalf("login: %d %s", res.Code, res.Body)
	}
	return res
}

func TestWholeLifecycleOverHTTPWithBearerTokens(t *testing.T) {
	r := newRig(t, nil)
	r.signUp(mail)

	login := r.login().json()
	access, refresh := login["access_token"].(string), login["refresh_token"].(string)
	if login["token_type"] != "Bearer" || access == "" || refresh == "" || login["session_id"] == "" {
		t.Fatalf("login response: %v", login)
	}

	me := r.do("GET", "/auth/me", nil, bearer(access))
	if me.Code != 200 || me.json()["email"] != mail || me.json()["status"] != "active" {
		t.Fatalf("me: %d %s", me.Code, me.Body)
	}
	if roles, ok := me.json()["roles"].([]any); !ok || len(roles) != 0 {
		t.Errorf("roles should be an empty list, not null: %s", me.Body)
	}
	if strings.Contains(me.Body.String(), "hash") || strings.Contains(me.Body.String(), "password") {
		t.Errorf("profile leaks credentials: %s", me.Body)
	}

	rot := r.do("POST", "/auth/refresh", map[string]string{"refresh_token": refresh})
	if rot.Code != 200 || rot.json()["refresh_token"] == refresh {
		t.Fatalf("refresh: %d %s", rot.Code, rot.Body)
	}
	if reuse := r.do("POST", "/auth/refresh", map[string]string{"refresh_token": refresh}); reuse.Code != 401 || reuse.errCode() != "invalid_token" {
		t.Fatalf("reuse must look like any other bad token: %d %s", reuse.Code, reuse.Body)
	}
	if res := r.do("GET", "/auth/me", nil, bearer(rot.json()["access_token"].(string))); res.Code != 401 {
		t.Errorf("reuse detection did not end the session: %d", res.Code)
	}

	// New session: change password, log out.
	tok := r.login().json()["access_token"].(string)
	if res := r.do("POST", "/auth/password/change", map[string]string{"current_password": pw, "new_password": newPW}, bearer(tok)); res.Code != 204 {
		t.Fatalf("change password: %d %s", res.Code, res.Body)
	}
	if res := r.do("POST", "/auth/logout", nil, bearer(tok)); res.Code != 204 {
		t.Fatalf("logout: %d", res.Code)
	}
	if res := r.do("GET", "/auth/me", nil, bearer(tok)); res.Code != 401 {
		t.Errorf("token works after logout: %d", res.Code)
	}
	if res := r.do("POST", "/auth/login", map[string]string{"email": mail, "password": pw}); res.Code != 401 {
		t.Errorf("old password still works: %d", res.Code)
	}
}

func TestPasswordResetEmailChangeAndDeletionOverHTTP(t *testing.T) {
	r := newRig(t, nil)
	r.signUp(mail)
	tok := r.login().json()["access_token"].(string)

	// Reset: request, then confirm with the emailed token; every session ends.
	if res := r.do("POST", "/auth/password/reset-request", map[string]string{"email": mail}); res.Code != 202 {
		t.Fatalf("reset request: %d", res.Code)
	}
	reset := r.mailer.Of(authtest.KindReset)[0].Token
	if res := r.do("POST", "/auth/password/reset", map[string]string{"token": reset, "password": newPW}); res.Code != 204 {
		t.Fatalf("reset: %d %s", res.Code, res.Body)
	}
	if res := r.do("GET", "/auth/me", nil, bearer(tok)); res.Code != 401 {
		t.Error("a session survived the reset")
	}
	if res := r.do("POST", "/auth/password/reset", map[string]string{"token": reset, "password": newPW}); res.Code != 400 || res.errCode() != "invalid_token" {
		t.Errorf("reset link reused: %d %s", res.Code, res.Body)
	}

	// Email change.
	tok = func() string {
		res := r.do("POST", "/auth/login", map[string]string{"email": mail, "password": newPW})
		return res.json()["access_token"].(string)
	}()
	if res := r.do("POST", "/auth/email/change", map[string]string{"password": newPW, "new_email": "alice2@example.com"}, bearer(tok)); res.Code != 202 {
		t.Fatalf("email change: %d %s", res.Code, res.Body)
	}
	link := r.mailer.Of(authtest.KindEmailChange)[0]
	if link.To != "alice2@example.com" {
		t.Errorf("link went to %s", link.To)
	}
	if res := r.do("POST", "/auth/email/confirm", map[string]string{"token": link.Token}); res.Code != 204 {
		t.Fatalf("confirm: %d %s", res.Code, res.Body)
	}

	// Logout everywhere, then delete.
	if res := r.do("POST", "/auth/logout-all", nil, bearer(tok)); res.Code != 204 {
		t.Fatalf("logout-all: %d", res.Code)
	}
	tok = func() string {
		res := r.do("POST", "/auth/login", map[string]string{"email": "alice2@example.com", "password": newPW})
		return res.json()["access_token"].(string)
	}()
	if res := r.do("POST", "/auth/account/delete", map[string]string{"password": "wrong wrong wrong wrong"}, bearer(tok)); res.Code != 401 {
		t.Errorf("delete with the wrong password: %d", res.Code)
	}
	if res := r.do("POST", "/auth/account/delete", map[string]string{"password": newPW}, bearer(tok)); res.Code != 204 {
		t.Fatalf("delete: %d %s", res.Code, res.Body)
	}
	if res := r.do("POST", "/auth/login", map[string]string{"email": "alice2@example.com", "password": newPW}); res.Code != 401 {
		t.Errorf("a deleted account can log in: %d", res.Code)
	}
}

func TestRequestBodiesAreStrictlyChecked(t *testing.T) {
	r := newRig(t, nil)
	huge := `{"email":"a@example.com","password":"` + strings.Repeat("x", 70<<10) + `"}`
	text := func(req *http.Request) { req.Header.Set("Content-Type", "text/plain") }
	noType := func(req *http.Request) { req.Header.Del("Content-Type") }
	form := func(req *http.Request) { req.Header.Set("Content-Type", "application/x-www-form-urlencoded") }
	cases := []struct {
		name string
		body any
		mod  func(*http.Request)
		code int
		err  string
	}{
		{"text/plain", `{"email":"a@example.com","password":"x"}`, text, 415, "unsupported_media_type"},
		{"no content type", `{"email":"a@example.com","password":"x"}`, noType, 415, "unsupported_media_type"},
		{"a form", "email=a%40example.com&password=x", form, 415, "unsupported_media_type"},
		{"json with a charset is fine", `{"email":"a@example.com","password":"x"}`, func(req *http.Request) { req.Header.Set("Content-Type", "application/json; charset=utf-8") }, 401, "invalid_credentials"},
		{"unknown field", `{"email":"a@example.com","password":"x","admin":true}`, nil, 400, "invalid_request"},
		{"wrong type", `{"email":123,"password":"x"}`, nil, 400, "invalid_request"},
		{"not json", `email=a`, nil, 400, "invalid_request"},
		{"truncated", `{"email":"a@example.com"`, nil, 400, "invalid_request"},
		{"empty body", ``, func(req *http.Request) { req.Header.Set("Content-Type", "application/json") }, 400, "invalid_request"},
		{"an array", `[{"email":"a@example.com"}]`, nil, 400, "invalid_request"},
		{"null", `null`, nil, 401, "invalid_credentials"},
		{"two objects", `{"email":"a@example.com","password":"x"}{"email":"b"}`, nil, 400, "invalid_request"},
		{"trailing junk", `{"email":"a@example.com","password":"x"} garbage`, nil, 400, "invalid_request"},
		{"too large", huge, nil, 413, "payload_too_large"},
	}
	for _, c := range cases {
		res := r.do("POST", "/auth/login", c.body, c.mod)
		if res.Code != c.code || res.errCode() != c.err {
			t.Errorf("%s: %d %s, want %d %s", c.name, res.Code, res.Body, c.code, c.err)
		}
	}
	for _, c := range cases {
		if res := r.do("POST", "/auth/login", c.body, c.mod); res.Header().Get("Content-Type") != "application/json; charset=utf-8" {
			t.Errorf("%s: error content type %q", c.name, res.Header().Get("Content-Type"))
		}
	}
}

func TestOversizedTokensNeverReachTheCore(t *testing.T) {
	r := newRig(t, nil)
	long := strings.Repeat("a", 600)
	for _, path := range []string{"/auth/verify", "/auth/email/confirm"} {
		if res := r.do("POST", path, map[string]string{"token": long}); res.Code != 400 || res.errCode() != "invalid_token" {
			t.Errorf("%s: %d %s", path, res.Code, res.Body)
		}
	}
	if res := r.do("POST", "/auth/password/reset", map[string]string{"token": long, "password": newPW}); res.errCode() != "invalid_token" {
		t.Errorf("reset: %s", res.Body)
	}
	if res := r.do("POST", "/auth/refresh", map[string]string{"refresh_token": long}); res.Code != 401 {
		t.Errorf("refresh: %d", res.Code)
	}
	if res := r.do("POST", "/auth/verify", map[string]string{"token": ""}); res.Code != 400 {
		t.Errorf("empty token: %d", res.Code)
	}
}

func TestWrongMethodAndUnknownPathsAnswerInTheSameJSONShape(t *testing.T) {
	r := newRig(t, nil)
	res := r.do("GET", "/auth/login", nil)
	if res.Code != 405 || res.errCode() != "method_not_allowed" || res.Header().Get("Allow") != "POST" {
		t.Errorf("GET login: %d %s Allow=%q", res.Code, res.Body, res.Header().Get("Allow"))
	}
	if res := r.do("POST", "/auth/me", map[string]string{}); res.Code != 405 || res.Header().Get("Allow") != "GET" {
		t.Errorf("POST me: %d allow=%q", res.Code, res.Header().Get("Allow"))
	}
	if res := r.do("GET", "/auth/nope", nil); res.Code != 404 || res.errCode() != "not_found" {
		t.Errorf("unknown: %d %s", res.Code, res.Body)
	}
	if res := r.do("GET", "/", nil); res.Code != 404 {
		t.Errorf("root: %d", res.Code)
	}
}

func TestAnswersDoNotRevealWhichAddressesHaveAccounts(t *testing.T) {
	r := newRig(t, nil)
	r.signUp(mail)
	same := func(name string, a, b resp) {
		t.Helper()
		if a.Code != b.Code || a.Body.String() != b.Body.String() {
			t.Errorf("%s differs:\n  %d %s\n  %d %s", name, a.Code, a.Body, b.Code, b.Body)
		}
	}
	// Different client addresses, so the rate limiter is not what is being compared.
	from := func(ip string) func(*http.Request) { return func(req *http.Request) { req.RemoteAddr = ip + ":1" } }
	same("register", r.do("POST", "/auth/register", map[string]string{"email": mail, "password": pw}, from("198.51.100.1")),
		r.do("POST", "/auth/register", map[string]string{"email": "new@example.com", "password": pw}, from("198.51.100.2")))
	same("reset request", r.do("POST", "/auth/password/reset-request", map[string]string{"email": mail}, from("198.51.100.3")),
		r.do("POST", "/auth/password/reset-request", map[string]string{"email": "nobody@example.com"}, from("198.51.100.4")))
	same("resend", r.do("POST", "/auth/verify/resend", map[string]string{"email": mail}, from("198.51.100.5")),
		r.do("POST", "/auth/verify/resend", map[string]string{"email": "nobody@example.com"}, from("198.51.100.6")))
	same("login", r.do("POST", "/auth/login", map[string]string{"email": mail, "password": "wrong wrong wrong wrong"}, from("198.51.100.7")),
		r.do("POST", "/auth/login", map[string]string{"email": "nobody@example.com", "password": "wrong wrong wrong wrong"}, from("198.51.100.8")))
}

func TestRateLimitAnswers429WithRetryAfter(t *testing.T) {
	r := newRig(t, nil)
	r.signUp(mail)
	for i := 0; i < 5; i++ {
		r.do("POST", "/auth/login", map[string]string{"email": mail, "password": "wrong wrong wrong wrong"})
	}
	res := r.do("POST", "/auth/login", map[string]string{"email": mail, "password": pw})
	if res.Code != 429 || res.errCode() != "rate_limited" || res.Header().Get("Retry-After") != "900" {
		t.Fatalf("%d %s Retry-After=%q", res.Code, res.Body, res.Header().Get("Retry-After"))
	}
	if res.json()["retry_after"] != float64(900) {
		t.Errorf("body %s", res.Body)
	}
}

func TestInfrastructureErrorsNeverLeakDetails(t *testing.T) {
	var logs bytes.Buffer
	r := newRig(t, func(c *httpapi.Config) { c.Logger = slog_(&logs) })
	r.users.err = errors.New(`pq: connection to 10.0.0.5:5432 refused for user "auth" password=hunter2`)
	res := r.do("POST", "/auth/login", map[string]string{"email": mail, "password": pw})
	if res.Code != 500 || res.Body.String() != "{\"error\":\"internal_error\"}\n" {
		t.Fatalf("%d %s", res.Code, res.Body)
	}
	for _, secret := range []string{"hunter2", "10.0.0.5", "pq:", "auth"} {
		if strings.Contains(res.Body.String(), secret) || strings.Contains(res.Header().Get("X-Debug"), secret) {
			t.Errorf("response leaks %q", secret)
		}
	}
	if !strings.Contains(logs.String(), "request failed") {
		t.Error("the failure was not logged for the operator")
	}
}

func TestProtectedRoutesNeedALoggedInCaller(t *testing.T) {
	r := newRig(t, nil)
	for _, c := range [][2]string{{"GET", "/auth/me"}, {"POST", "/auth/logout"}, {"POST", "/auth/logout-all"}, {"POST", "/auth/password/change"}, {"POST", "/auth/email/change"}, {"POST", "/auth/account/delete"}} {
		var body any
		if c[0] == "POST" {
			body = map[string]string{}
		}
		for name, mod := range map[string]func(*http.Request){"no token": func(*http.Request) {}, "garbage token": bearer("garbage")} {
			res := r.do(c[0], c[1], body, mod)
			if res.Code != 401 || res.errCode() != "unauthorized" || res.Header().Get("WWW-Authenticate") != "Bearer" {
				t.Errorf("%s %s (%s): %d %s", c[0], c[1], name, res.Code, res.Body)
			}
		}
	}
}

func TestInputProblemsAreReportedWithoutDetails(t *testing.T) {
	r := newRig(t, nil)
	if res := r.do("POST", "/auth/register", map[string]string{"email": "not-an-email", "password": pw}); res.Code != 400 || res.errCode() != "invalid_email" {
		t.Errorf("email: %d %s", res.Code, res.Body)
	}
	res := r.do("POST", "/auth/register", map[string]string{"email": mail, "password": "short"})
	if res.Code != 400 || res.errCode() != "weak_password" || res.json()["message"] == "" {
		t.Errorf("password: %d %s", res.Code, res.Body)
	}
}

func TestSessionRecordsTheClientAddressAndASanitisedUserAgent(t *testing.T) {
	proxies, _ := httpauth.ParseTrustedProxies([]string{"10.0.0.0/8"})
	r := newRig(t, func(c *httpapi.Config) { c.ClientIP = httpauth.ClientIP(proxies) })
	r.signUp(mail)
	res := r.do("POST", "/auth/login", map[string]string{"email": mail, "password": pw}, func(req *http.Request) {
		req.RemoteAddr = "10.1.1.1:443" // our proxy
		req.Header.Set("X-Forwarded-For", "6.6.6.6, 198.51.100.77")
		req.Header.Set("User-Agent", "Evil\r\nInjected: header\x00"+strings.Repeat("x", 500))
	})
	if res.Code != 200 {
		t.Fatal(res.Body)
	}
	sessions := r.sessions.All()
	got := sessions[len(sessions)-1]
	if got.IP != "198.51.100.77" {
		t.Errorf("session IP %q: the forged left-hand entry must not be used", got.IP)
	}
	if strings.ContainsAny(got.UserAgent, "\r\n\x00") || len(got.UserAgent) > 256 {
		t.Errorf("user agent not sanitised: %q (%d bytes)", got.UserAgent, len(got.UserAgent))
	}
}

func TestSecurityHeadersAndHealthProbes(t *testing.T) {
	ready := errors.New("db down")
	r := newRig(t, func(c *httpapi.Config) { c.Ready = func(context.Context) error { return ready } })
	for _, res := range []resp{r.do("GET", "/healthz", nil), r.do("GET", "/readyz", nil), r.do("GET", "/nope", nil), r.do("POST", "/auth/login", `x`, nil)} {
		for _, h := range []string{"X-Content-Type-Options", "X-Frame-Options", "Content-Security-Policy", "Strict-Transport-Security", "Referrer-Policy", "Cache-Control"} {
			if res.Header().Get(h) == "" {
				t.Errorf("%d response lacks %s", res.Code, h)
			}
		}
	}
	if res := r.do("GET", "/healthz", nil); res.Code != 200 {
		t.Errorf("healthz %d", res.Code)
	}
	res := r.do("GET", "/readyz", nil)
	if res.Code != 503 || strings.Contains(res.Body.String(), "db down") {
		t.Errorf("readyz: %d %s", res.Code, res.Body)
	}
	ready = nil
	r2 := newRig(t, func(c *httpapi.Config) { c.DisableHSTS = true })
	if r2.do("GET", "/healthz", nil).Header().Get("Strict-Transport-Security") != "" {
		t.Error("HSTS set although disabled")
	}
}

func TestCORSAppliesWhenConfigured(t *testing.T) {
	cors, _ := httpauth.NewCORS(httpauth.CORSConfig{AllowedOrigins: []string{"https://app.example.com"}, AllowCredentials: true})
	r := newRig(t, func(c *httpapi.Config) { c.CORS = cors })
	res := r.do("POST", "/auth/login", map[string]string{"email": mail, "password": pw}, func(req *http.Request) { req.Header.Set("Origin", "https://app.example.com") })
	if res.Header().Get("Access-Control-Allow-Origin") != "https://app.example.com" {
		t.Errorf("%v", res.Header())
	}
	res = r.do("OPTIONS", "/auth/login", nil, func(req *http.Request) {
		req.Header.Set("Origin", "https://app.example.com")
		req.Header.Set("Access-Control-Request-Method", "POST")
	})
	if res.Code != 204 {
		t.Errorf("preflight %d", res.Code)
	}
}

func TestNewRefusesBadConfiguration(t *testing.T) {
	r := newRig(t, nil)
	csrf, _ := httpauth.NewCSRF(httpauth.CSRFConfig{Secret: []byte(strings.Repeat("k", 32))})
	cookies := httpauth.DefaultCookies()
	bad := httpauth.DefaultCookies()
	bad.SameSite = http.SameSiteNoneMode
	for name, cfg := range map[string]httpapi.Config{
		"no service":       {},
		"cookies, no CSRF": {Service: r.svc, Cookies: &cookies},
		"CSRF, no cookies": {Service: r.svc, CSRF: csrf},
		"bad cookie setup": {Service: r.svc, Cookies: &bad, CSRF: csrf},
	} {
		if _, err := httpapi.New(cfg); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
