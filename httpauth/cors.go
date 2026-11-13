package httpauth

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// CORSConfig is an allowlist of origins that may call the API from a browser.
type CORSConfig struct {
	AllowedOrigins   []string // exact origins, e.g. "https://app.example.com". No wildcards.
	AllowedMethods   []string // default GET, POST, PUT, PATCH, DELETE
	AllowedHeaders   []string // default Authorization, Content-Type, X-CSRF-Token
	AllowCredentials bool     // lets the browser send cookies; needs a real origin list
	MaxAge           time.Duration
}

// CORS answers cross-origin requests from allowed origins only. It echoes the exact
// request origin (never "*", never "null"), because a wildcard together with
// credentials would let any website act as the logged-in user.
type CORS struct {
	allowed map[string]struct{}
	methods string
	headers string
	creds   bool
	maxAge  string
}

// NewCORS validates the allowlist. "*" is refused: list the origins you trust.
func NewCORS(cfg CORSConfig) (*CORS, error) {
	if len(cfg.AllowedOrigins) == 0 {
		return nil, errors.New("httpauth: CORS needs at least one allowed origin")
	}
	c := &CORS{allowed: map[string]struct{}{}, creds: cfg.AllowCredentials}
	for _, o := range cfg.AllowedOrigins {
		if o == "*" {
			return nil, errors.New(`httpauth: CORS origin "*" is not allowed; list the origins you trust`)
		}
		if _, err := parseOrigin(o); err != nil {
			return nil, err
		}
		c.allowed[o] = struct{}{}
	}
	methods, headers := cfg.AllowedMethods, cfg.AllowedHeaders
	if len(methods) == 0 {
		methods = []string{"GET", "POST", "PUT", "PATCH", "DELETE"}
	}
	if len(headers) == 0 {
		headers = []string{"Authorization", "Content-Type", "X-CSRF-Token"}
	}
	c.methods, c.headers = strings.Join(methods, ", "), strings.Join(headers, ", ")
	if cfg.MaxAge > 0 {
		c.maxAge = strconv.Itoa(int(cfg.MaxAge.Seconds()))
	}
	return c, nil
}

// Middleware adds CORS headers for allowed origins and answers preflight requests itself.
// A request from another origin is not blocked here (CORS is enforced by the browser);
// it just gets no CORS headers, so the browser withholds the response from the page.
func (c *CORS) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Add("Vary", "Origin")
		origin := r.Header.Get("Origin")
		_, ok := c.allowed[origin]
		preflight := r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != ""

		if origin != "" && ok {
			h.Set("Access-Control-Allow-Origin", origin)
			if c.creds {
				h.Set("Access-Control-Allow-Credentials", "true")
			}
		}
		if preflight {
			h.Add("Vary", "Access-Control-Request-Method")
			h.Add("Vary", "Access-Control-Request-Headers")
			if !ok {
				writeError(w, http.StatusForbidden)
				return
			}
			h.Set("Access-Control-Allow-Methods", c.methods)
			h.Set("Access-Control-Allow-Headers", c.headers)
			if c.maxAge != "" {
				h.Set("Access-Control-Max-Age", c.maxAge)
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}
