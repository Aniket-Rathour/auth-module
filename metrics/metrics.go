// Package metrics exposes counters in the Prometheus text format, with no dependencies.
//
// Registry holds counters and serves them over HTTP. Auditor turns audit events into the
// counters the alert rules in docs/alerts.md are written against:
//
//	auth_events_total{type}              every audit event
//	auth_login_total{result}             result is ok or failed; failure rate = failed / (ok + failed)
//	auth_login_failures_total{reason}    wrong_password, unknown_user, invalid_email, status_...
//	auth_refresh_reuse_total             refresh tokens used twice: always worth a look
//	auth_reset_emails_total              password reset emails queued
//	auth_rate_limited_total{scope}       requests refused by the rate limiter, by scope
//
// Labels are bounded: a counter holds at most MaxSeries distinct label sets and folds the
// rest into "other", so a flood of made-up values cannot grow memory without limit.
package metrics

import (
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// MaxSeries is how many distinct label combinations one counter keeps.
const MaxSeries = 1000

var (
	metricName = regexp.MustCompile(`^[a-zA-Z_:][a-zA-Z0-9_:]*$`)
	labelName  = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)
)

// Registry is a set of counters. It is safe for concurrent use.
type Registry struct {
	mu       sync.Mutex
	counters map[string]*Counter
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry { return &Registry{counters: map[string]*Counter{}} }

// Counter registers a counter. Bad names and duplicates are programming mistakes and panic at startup.
func (r *Registry) Counter(name, help string, labels ...string) *Counter {
	if !metricName.MatchString(name) {
		panic("metrics: invalid metric name " + strconv.Quote(name))
	}
	for _, l := range labels {
		if !labelName.MatchString(l) || strings.HasPrefix(l, "__") {
			panic("metrics: invalid label name " + strconv.Quote(l))
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, dup := r.counters[name]; dup {
		panic("metrics: duplicate metric " + name)
	}
	c := &Counter{name: name, help: help, labels: labels, series: map[string]*series{}}
	r.counters[name] = c
	return c
}

// Counter counts events, split by label values.
type Counter struct {
	name, help string
	labels     []string

	mu     sync.Mutex
	series map[string]*series // by joined label values
}

type series struct {
	values []string
	n      uint64
}

// Inc adds one for the given label values (one per label, in order).
func (c *Counter) Inc(values ...string) { c.Add(1, values...) }

// Add adds n for the given label values.
func (c *Counter) Add(n uint64, values ...string) {
	if len(values) != len(c.labels) {
		panic(fmt.Sprintf("metrics: %s takes %d label values, got %d", c.name, len(c.labels), len(values)))
	}
	key := strings.Join(values, "\xff")
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.series[key]
	if s == nil {
		if len(c.series) >= MaxSeries {
			values = make([]string, len(c.labels))
			for i := range values {
				values[i] = "other"
			}
			key = strings.Join(values, "\xff")
			s = c.series[key]
		}
		if s == nil {
			s = &series{values: append([]string(nil), values...)}
			c.series[key] = s
		}
	}
	s.n += n
}

// Write renders all counters in the Prometheus text exposition format (version 0.0.4),
// sorted so the output is stable.
func (r *Registry) Write(w io.Writer) error {
	r.mu.Lock()
	names := make([]string, 0, len(r.counters))
	for n := range r.counters {
		names = append(names, n)
	}
	r.mu.Unlock()
	sort.Strings(names)

	var b strings.Builder
	for _, n := range names {
		r.mu.Lock()
		c := r.counters[n]
		r.mu.Unlock()
		c.write(&b)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func (c *Counter) write(b *strings.Builder) {
	fmt.Fprintf(b, "# HELP %s %s\n# TYPE %s counter\n", c.name, escapeHelp(c.help), c.name)
	c.mu.Lock()
	rows := make([]*series, 0, len(c.series))
	for _, s := range c.series {
		rows = append(rows, &series{values: s.values, n: s.n})
	}
	c.mu.Unlock()
	sort.Slice(rows, func(i, j int) bool {
		return strings.Join(rows[i].values, "\xff") < strings.Join(rows[j].values, "\xff")
	})
	for _, s := range rows {
		b.WriteString(c.name)
		if len(c.labels) > 0 {
			b.WriteByte('{')
			for i, l := range c.labels {
				if i > 0 {
					b.WriteByte(',')
				}
				fmt.Fprintf(b, `%s="%s"`, l, escapeLabel(s.values[i]))
			}
			b.WriteByte('}')
		}
		fmt.Fprintf(b, " %d\n", s.n)
	}
}

func escapeHelp(s string) string {
	return strings.NewReplacer(`\`, `\\`, "\n", `\n`).Replace(s)
}

func escapeLabel(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s)
}

// Handler serves the metrics. Put it on an internal port or behind authentication: the
// numbers are for operators, not for the internet.
func (r *Registry) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_ = r.Write(w)
	})
}
