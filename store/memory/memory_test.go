package memory_test

import (
	"testing"

	"github.com/bernardoforcillo/vpnx/core"
	"github.com/bernardoforcillo/vpnx/store/memory"
	"github.com/bernardoforcillo/vpnx/store/storetest"
)

// TestMemoryStore runs the shared Datastore contract against the in-memory
// implementation. When a SQL store is added, its test will be a one-liner just
// like this one.
func TestMemoryStore(t *testing.T) {
	storetest.RunConformance(t, func() core.Datastore { return memory.New() })
}
