package httpauth

import (
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/Aniket-Rathour/auth-module/redact"
)

// AccessLog logs one line per request: method, path, status, size, duration and client address.
// That is all it can see of the request. It never reads the body, the headers (so no
// Authorization or Cookie) or the query string (reset and verification links carry tokens
// there), and the path is passed through redact.String in case a token is part of it. Auth
// routes get no more logging than any other route.
//
// The address is the connection's. Behind a proxy that is the proxy: resolve the real
// client address in your own middleware and log that instead.
func AccessLog(log *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			rec := &statusWriter{ResponseWriter: w, status: http.StatusOK}
			next.ServeHTTP(rec, r)
			host, _, err := net.SplitHostPort(r.RemoteAddr)
			if err != nil {
				host = r.RemoteAddr
			}
			log.LogAttrs(r.Context(), slog.LevelInfo, "request",
				slog.String("method", r.Method),
				slog.String("path", redact.String(r.URL.Path)),
				slog.Int("status", rec.status),
				slog.Int("bytes", rec.bytes),
				slog.Duration("took", time.Since(start)),
				slog.String("ip", host),
			)
		})
	}
}

type statusWriter struct {
	http.ResponseWriter
	status int
	bytes  int
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	n, err := w.ResponseWriter.Write(b)
	w.bytes += n
	return n, err
}

// Unwrap lets http.ResponseController reach the real writer (flushing, deadlines).
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
