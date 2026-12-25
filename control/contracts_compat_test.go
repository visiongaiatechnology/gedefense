package main

import (
	"errors"
	"fmt"
	"testing"

	"github.com/visiongaiatechnology/gedefense/control/internal/contracts"
)

func TestContractsCompatibilityAliasKeepsSentinelIdentity(t *testing.T) {
	if ErrSuppressedByTestMode != contracts.ErrSuppressedByTestMode {
		t.Fatal("package-main compatibility alias must reference the contracts sentinel identity")
	}
	wrapped := fmt.Errorf("suppressed: %w", ErrSuppressedByTestMode)
	if !errors.Is(wrapped, contracts.ErrSuppressedByTestMode) {
		t.Fatal("errors.Is must classify wrapped package-main alias as the contracts sentinel")
	}
}
