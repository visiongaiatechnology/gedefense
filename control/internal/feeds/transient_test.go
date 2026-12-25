// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
package feeds

import (
	"errors"
	"testing"
)

func TestTransientError(t *testing.T) {
	t.Parallel()
	cause := errors.New("connection reset")
	err := NewTransientError("feed request failed", cause)
	if err.Error() != "feed request failed: connection reset" {
		t.Fatalf("Error() = %q", err.Error())
	}
	if !errors.Is(err, cause) || err.Unwrap() != cause {
		t.Fatal("TransientError does not unwrap to its cause")
	}
	var concrete *TransientError
	if !errors.As(error(err), &concrete) || concrete != err {
		t.Fatal("TransientError identity lost")
	}
	if err.Message != "feed request failed" || err.Err != cause {
		t.Fatalf("TransientError fields = %+v", err)
	}

	bare := NewTransientError("HTTP 503", nil)
	if bare.Error() != "HTTP 503" || bare.Unwrap() != nil {
		t.Fatalf("bare TransientError = %q / unwrap %v", bare.Error(), bare.Unwrap())
	}
	if errors.Is(bare, NewThreatIntelValidationException("validation failed", nil)) {
		t.Fatal("transient error unexpectedly matches a validation exception")
	}
}
