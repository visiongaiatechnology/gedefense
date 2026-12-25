// STATUS: GOLD
//
// Package contracts is the Layer-1 shared vocabulary of the GeDefense control
// plane. It intentionally has no imports outside the Go standard library and
// no dependencies on any higher layer. Shared sentinels live here so a domain
// engine can classify a deliberately suppressed action without importing the
// policy/test-mode implementation that produced it.
package contracts

import "errors"

// ErrSuppressedByTestMode is the expected-suppression sentinel returned instead
// of a failed enforcement error. Callers must not treat it as a rollback or
// failure: the persistent IP-ban mutation was deliberately withheld by the
// operator's time-boxed test mode, while detection, evidence and the incident
// remain in force.
var ErrSuppressedByTestMode = errors.New("action suppressed by test mode: persistent IP ban withheld")
