package metrics_test

import (
	"context"
	"fmt"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"

	auth "github.com/Aniket-Rathour/auth-module"
	"github.com/Aniket-Rathour/auth-module/metrics"
)

func render(t testing.TB, r *metrics.Registry) string {
	t.Helper()
	var b strings.Builder
	if err := r.Write(&b); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestExpositionFormat(t *testing.T) {
	r := metrics.NewRegistry()
	c := r.Counter("demo_total", "A demo.\nSecond line with a \\ backslash.", "kind", "who")
	c.Inc("a", "x")
	c.Add(4, "a", "x")
	c.Inc("b", `quote " and \ and
newline`)
	r.Counter("empty_total", "Nothing yet.")
	r.Counter("plain_total", "No labels.").Add(7)

	want := `# HELP demo_total A demo.\nSecond line with a \\ backslash.
# TYPE demo_total counter
demo_total{kind="a",who="x"} 5
demo_total{kind="b",who="quote \" and \\ and\nnewline"} 1
# HELP empty_total Nothing yet.
# TYPE empty_total counter
# HELP plain_total No labels.
# TYPE plain_total counter
plain_total 7
`
	if got := render(t, r); got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestHandlerServesTheTextFormat(t *testing.T) {
	r := metrics.NewRegistry()
	r.Counter("x_total", "x").Inc()
	rec := httptest.NewRecorder()
	r.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain; version=0.0.4") {
		t.Errorf("content type %q", ct)
	}
	if !strings.Contains(rec.Body.String(), "x_total 1") {
		t.Errorf("body %q", rec.Body)
	}
}

func TestProgrammingMistakesPanicAtStartup(t *testing.T) {
	r := metrics.NewRegistry()
	r.Counter("ok_total", "h", "l")
	for name, f := range map[string]func(){
		"bad metric name":   func() { r.Counter("1bad", "h") },
		"bad label name":    func() { r.Counter("a_total", "h", "bad-label") },
		"reserved label":    func() { r.Counter("b_total", "h", "__x") },
		"duplicate":         func() { r.Counter("ok_total", "h") },
		"wrong value count": func() { r.Counter("c_total", "h", "l").Inc() },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s: no panic", name)
				}
			}()
			f()
		}()
	}
}

func TestLabelCardinalityIsBounded(t *testing.T) {
	r := metrics.NewRegistry()
	c := r.Counter("flood_total", "h", "v")
	for i := 0; i < metrics.MaxSeries*5; i++ {
		c.Inc(fmt.Sprintf("value-%d", i))
	}
	out := render(t, r)
	if lines := strings.Count(out, "flood_total{"); lines > metrics.MaxSeries+1 {
		t.Fatalf("%d series", lines)
	}
	if !strings.Contains(out, `flood_total{v="other"} 4000`) {
		t.Errorf("overflow not folded into other: %s", out[len(out)-200:])
	}
}

func TestConcurrentIncrementsAreExact(t *testing.T) {
	r := metrics.NewRegistry()
	c := r.Counter("race_total", "h", "k")
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 1000; i++ {
				c.Inc("a")
			}
		}()
	}
	wg.Wait()
	if !strings.Contains(render(t, r), `race_total{k="a"} 16000`) {
		t.Error("lost updates")
	}
}

func TestAuditorTurnsEventsIntoTheCountersTheAlertsUse(t *testing.T) {
	r := metrics.NewRegistry()
	a := metrics.NewAuditor(r)
	ctx := context.Background()
	for _, e := range []auth.Event{
		{Type: auth.EventLoginOK},
		{Type: auth.EventLoginFailed, Reason: "wrong_password"},
		{Type: auth.EventLoginFailed, Reason: "wrong_password"},
		{Type: auth.EventLoginFailed, Reason: "unknown_user"},
		{Type: auth.EventLoginFailed, Reason: "Some free text with an alice@example.com in it"},
		{Type: auth.EventRefreshReuse},
		{Type: auth.EventResetRequested}, {Type: auth.EventResetRequested},
		{Type: auth.EventRateLimited, Reason: "login"},
		{Type: auth.EventLogout},
	} {
		if err := a.Record(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	out := render(t, r)
	for _, want := range []string{
		`auth_login_total{result="failed"} 4`, `auth_login_total{result="ok"} 1`,
		`auth_login_failures_total{reason="wrong_password"} 2`, `auth_login_failures_total{reason="unknown_user"} 1`,
		`auth_login_failures_total{reason="other"} 1`,
		"auth_refresh_reuse_total 1", "auth_reset_emails_total 2", `auth_rate_limited_total{scope="login"} 1`,
		`auth_events_total{type="logout"} 1`, `auth_events_total{type="login_failed"} 4`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "alice") {
		t.Error("free text reached a label")
	}
}

// The alert rules are only useful if they name metrics that exist.
func TestEveryMetricNamedInTheAlertRulesExists(t *testing.T) {
	doc, err := os.ReadFile("../docs/alerts.md")
	if err != nil {
		t.Fatal(err)
	}
	r := metrics.NewRegistry()
	metrics.NewAuditor(r)
	exposed := render(t, r)
	names := regexp.MustCompile(`\bauth_[a-z_]+_total\b`).FindAllString(string(doc), -1)
	if len(names) < 4 {
		t.Fatalf("alerts.md names only %d metrics", len(names))
	}
	for _, n := range names {
		if !strings.Contains(exposed, "# TYPE "+n+" counter") {
			t.Errorf("alerts.md uses %s, which the module does not expose", n)
		}
	}
}
