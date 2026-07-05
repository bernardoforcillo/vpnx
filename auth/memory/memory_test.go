package memory_test

import (
	"testing"

	"github.com/bernardoforcillo/vpnx/auth/authtest"
	"github.com/bernardoforcillo/vpnx/auth/memory"
)

// TestMemoryAuthenticator runs the shared Authenticator contract against the
// in-memory implementation, provisioning one dev auth key as the fixture.
func TestMemoryAuthenticator(t *testing.T) {
	authtest.RunConformance(t, func() authtest.Fixture {
		const key = "dev-auth-key"
		return authtest.Fixture{
			Auth:         memory.New(memory.WithAuthKey(key, "net1", "user1")),
			NetworkID:    "net1",
			UserID:       "user1",
			ValidAuthKey: key,
		}
	})
}
