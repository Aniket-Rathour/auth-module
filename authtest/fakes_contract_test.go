package authtest_test

import (
	"testing"

	"github.com/Aniket-Rathour/auth-module/authtest"
	"github.com/Aniket-Rathour/auth-module/authtest/storetest"
)

// The fakes must obey the same contract as the real stores.
func TestFakesMeetTheStoreContract(t *testing.T) {
	storetest.Run(t, func(t *testing.T) storetest.Stores {
		u := authtest.NewUsers()
		return storetest.Stores{Users: u, Sessions: authtest.NewSessions(), Refresh: authtest.NewRefresh(), Tokens: authtest.NewTokens(), Purger: u}
	})
}
