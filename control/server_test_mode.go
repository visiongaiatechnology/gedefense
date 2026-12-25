// STATUS: DIAMANT VGT SUPREME
//
// HTTP surface for the TTL-bounded block_without_ban test mode. Routes are
// registered behind s.auth: GET is readable by an authenticated observer,
// POST and DELETE require the operator role (and replay/evidence gates) via the
// common auth middleware. There is no anonymous surface.

package main

import (
	"errors"
	"net/http"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/httpapi"
)

type testModeWriteRequest = httpapi.TestModeWriteRequest

// statusWithTestMode extends the /api/v1/status response with the top-level
// test_mode field without altering the Snapshot type used everywhere else.
type statusWithTestMode struct {
	Snapshot
	Styx     *StyxStatus        `json:"styx,omitempty"`
	TestMode TestModeStatusView `json:"test_mode"`
}

type apiTestModeHost struct{ s *APIServer }

func (h apiTestModeHost) HasSettings() bool             { return h.s != nil && h.s.settings != nil }
func (h apiTestModeHost) HasState() bool                { return h.s != nil && h.s.state != nil }
func (h apiTestModeHost) ReconcileExpiry(now time.Time) { h.s.state.reconcileTestModeExpiry(now) }
func (h apiTestModeHost) Status(now time.Time) TestModeStatusView {
	return h.s.state.testModeStatus(now)
}
func (h apiTestModeHost) Update(tm *TestModeSettings) error {
	current := h.s.settings.Get()
	if tm == nil && current.TestMode == nil {
		return nil
	}
	next := cloneRuntimeSettings(current)
	next.TestMode = tm
	updated, err := h.s.settings.Update(next)
	if err != nil {
		return err
	}
	if err := h.s.applyRuntimeSettings(current, updated, "test-mode"); err != nil {
		rolledBack, rollbackErr := h.s.settings.Rollback(current.Revision)
		if rollbackErr == nil {
			_ = h.s.applyRuntimeSettings(updated, rolledBack, "test-mode-rollback")
		}
		return errors.Join(err, rollbackErr)
	}
	return nil
}

func (s *APIServer) testModeStatus(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleTestModeStatus(apiTestModeHost{s: s}, w, r)
}

func (s *APIServer) testModeEnable(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleTestModeEnable(apiTestModeHost{s: s}, w, r)
}

func (s *APIServer) testModeDisable(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleTestModeDisable(apiTestModeHost{s: s}, w, r)
}
