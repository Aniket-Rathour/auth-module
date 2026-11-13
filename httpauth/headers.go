package httpauth

import "net/http"

// HeaderOptions tune Headers.
type HeaderOptions struct {
	// HSTS adds Strict-Transport-Security. Leave it true behind HTTPS; turn it off for local http.
	HSTS bool
}

// Headers sets security headers on every response, written before the handler runs
// so error responses carry them too. They suit a JSON API:
//
//	Strict-Transport-Security  browsers use HTTPS for two years, subdomains included
//	X-Content-Type-Options     no content sniffing
//	X-Frame-Options, CSP       never framed (clickjacking); nothing may load from anywhere
//	Referrer-Policy            no URL leaks to other sites
//	Cache-Control              responses with tokens or personal data are not cached
//	Cross-Origin-Resource-Policy  other sites cannot embed the responses
//
// A handler that serves pages needs its own CSP; set it there and it replaces this one.
func Headers(o HeaderOptions) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h := w.Header()
			if o.HSTS {
				h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
			}
			h.Set("X-Content-Type-Options", "nosniff")
			h.Set("X-Frame-Options", "DENY")
			h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
			h.Set("Referrer-Policy", "no-referrer")
			h.Set("Cache-Control", "no-store")
			h.Set("Cross-Origin-Resource-Policy", "same-origin")
			next.ServeHTTP(w, r)
		})
	}
}
