package contracts

import (
	"errors"
	"fmt"
	"testing"
)

func TestErrSuppressedByTestModeIsClassifiable(t *testing.T) {
	if ErrSuppressedByTestMode == nil {
		t.Fatal("ErrSuppressedByTestMode must not be nil")
	}
	if ErrSuppressedByTestMode.Error() == "" {
		t.Fatal("ErrSuppressedByTestMode must carry an operator-readable reason")
	}
	wrapped := fmt.Errorf("contain %s: %w", "192.0.2.10", ErrSuppressedByTestMode)
	if !errors.Is(wrapped, ErrSuppressedByTestMode) {
		t.Fatal("wrapped suppression error must match ErrSuppressedByTestMode")
	}
	if errors.Is(errors.New("other"), ErrSuppressedByTestMode) {
		t.Fatal("unrelated error must not match ErrSuppressedByTestMode")
	}
}
