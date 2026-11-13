package redistest_test

import (
	"testing"
	"time"

	auth "github.com/Aniket-Rathour/auth-module"
	"github.com/Aniket-Rathour/auth-module/authtest"
	"github.com/Aniket-Rathour/auth-module/ratelimit/redislimit"
	"github.com/Aniket-Rathour/auth-module/token"
)

// wire builds a Service whose limiter is the Redis one.
func wire(t *testing.T, r *rig) (*token.Issuer, *auth.Service) {
	t.Helper()
	key, _ := token.GenerateKey("k1")
	iss, err := token.NewIssuer(token.Config{Issuer: "i", Audience: "a", Lifetime: 10 * time.Minute, Leeway: 30 * time.Second, Signing: key})
	if err != nil {
		t.Fatal(err)
	}
	lim, err := redislimit.New(goRedis{r.rc}, cfg, r.clock, "svc:")
	if err != nil {
		t.Fatal(err)
	}
	svc, err := auth.New(auth.Deps{Users: authtest.NewUsers(), Sessions: authtest.NewSessions(), Refresh: authtest.NewRefresh(), Tokens: authtest.NewTokens(),
		Mailer: authtest.NewMailer(), Limiter: lim, Hasher: authtest.NewHasher(), Access: iss}, auth.DefaultConfig(), auth.WithClock(r.clock))
	if err != nil {
		t.Fatal(err)
	}
	return iss, svc
}
