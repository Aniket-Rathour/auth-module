package auth_test

import (
	"strings"
	"testing"
	"time"

	auth "github.com/Aniket-Rathour/auth-module"
	"github.com/Aniket-Rathour/auth-module/authtest"
)

func TestDefaultConfigIsValid(t *testing.T) {
	if err := auth.DefaultConfig().Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestBadConfigFailsLoudlyWithAClearMessage(t *testing.T) {
	tests := map[string]struct {
		mutate func(*auth.Config)
		want   string
	}{
		"short passwords":       {func(c *auth.Config) { c.PasswordPolicy.MinLen = 8 }, "MinLen is 8"},
		"tiny max":              {func(c *auth.Config) { c.PasswordPolicy.MaxLen = 20 }, "MaxLen is 20"},
		"huge max":              {func(c *auth.Config) { c.PasswordPolicy.MaxLen = 100000 }, "MaxLen is 100000"},
		"refresh too short":     {func(c *auth.Config) { c.RefreshLifetime = time.Minute }, "RefreshLifetime is 1m0s"},
		"refresh too long":      {func(c *auth.Config) { c.RefreshLifetime = 1000 * 24 * time.Hour }, "RefreshLifetime"},
		"session under refresh": {func(c *auth.Config) { c.SessionLifetime = time.Hour }, "SessionLifetime is 1h0m0s"},
		"session too long":      {func(c *auth.Config) { c.SessionLifetime = 5 * 365 * 24 * time.Hour }, "SessionLifetime"},
		"verify too short":      {func(c *auth.Config) { c.VerifyLifetime = time.Minute }, "VerifyLifetime is 1m0s"},
		"verify too long":       {func(c *auth.Config) { c.VerifyLifetime = 30 * 24 * time.Hour }, "VerifyLifetime"},
		"reset too short":       {func(c *auth.Config) { c.ResetLifetime = time.Minute }, "ResetLifetime is 1m0s"},
		"reset too long":        {func(c *auth.Config) { c.ResetLifetime = 24 * time.Hour }, "ResetLifetime is 24h0m0s"},
		"retention too short":   {func(c *auth.Config) { c.DeletedRetention = time.Hour }, "DeletedRetention is 1h0m0s"},
		"retention too long":    {func(c *auth.Config) { c.DeletedRetention = 10 * 365 * 24 * time.Hour }, "DeletedRetention"},
		"zero value":            {func(c *auth.Config) { *c = auth.Config{} }, "MinLen"},
	}
	for name, tc := range tests {
		c := auth.DefaultConfig()
		tc.mutate(&c)
		err := c.Validate()
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want mention of %q", name, err, tc.want)
		}
	}
}

func TestNewReportsEveryProblemAtOnce(t *testing.T) {
	_, err := auth.New(auth.Deps{Users: authtest.NewUsers()}, auth.Config{})
	if err == nil {
		t.Fatal("empty setup accepted")
	}
	for _, want := range []string{"Deps.Sessions", "Deps.Refresh", "Deps.Tokens", "Deps.Mailer", "Deps.Limiter", "Deps.Hasher", "Deps.Access", "MinLen", "RefreshLifetime"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not mention %s:\n%v", want, err)
		}
	}
	if strings.Contains(err.Error(), "Deps.Users") {
		t.Error("reported a dependency that was given")
	}
}
