//go:build integration

package assessment_test

import (
	"testing"

	"github.com/synt0x-lab/triagex/internal/platform/database/dbtest"
)

// TestMain removes the package's MySQL server after its tests.
func TestMain(m *testing.M) { dbtest.Main(m) }
