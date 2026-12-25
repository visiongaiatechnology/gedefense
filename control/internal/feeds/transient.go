// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package feeds

import "fmt"

// TransientError marks a failure that is worth retrying: a network fault or a
// temporary upstream status. Deterministic rejections (validation or security)
// are never retried. The root `feedTransientError`/`newFeedTransientError`
// names are aliases/wrappers of this type so `threatFeedRetryable` keeps its
// historical type identity.
type TransientError struct {
	Message string
	Err     error
}

func (e *TransientError) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("%s: %v", e.Message, e.Err)
	}
	return e.Message
}

func (e *TransientError) Unwrap() error { return e.Err }

func NewTransientError(message string, err error) *TransientError {
	return &TransientError{Message: message, Err: err}
}
