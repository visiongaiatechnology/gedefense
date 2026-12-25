// STATUS: DIAMANT VGT SUPREME
package main

import (
	"strings"
	"testing"
)

// TestHardeningSwitchesAreAllSelectable pins the interaction contract for the control
// list. The preflight button verifies a selection; it does not apply one. Disabling the
// controls that were already PROTECTED made ten switches inert on a hardened host for
// no security reason, which is what the operator saw.
func TestHardeningSwitchesAreAllSelectable(t *testing.T) {
	t.Parallel()
	// Wave 2a moved the hardening switch renderer out of app.js into the overview
	// view module; the renderer contract below is unchanged.
	source := embeddedWebFile(t, "js/views_overview.js")

	start := strings.Index(source, "function renderHardeningSwitches(checks)")
	if start < 0 {
		t.Fatal("the hardening switch renderer is gone")
	}
	end := strings.Index(source[start:], "\n}")
	if end < 0 {
		t.Fatal("the hardening switch renderer is unterminated")
	}
	body := source[start : start+end]

	// Every administrable control must render a control element. A disabled attribute
	// driven by the measured state is what made them inert.
	if strings.Contains(body, "input.disabled") {
		t.Fatal("the hardening switch is disabled by its measured state again")
	}
	// The control must be reachable: either the wrapper is a label or the input carries
	// an explicit wiring. The primitive used here is a label.
	if !strings.Contains(body, "document.createElement('label')") {
		t.Fatal("the hardening switch is no longer wrapped in a label, so a click on the visible track does nothing")
	}
	// The primitive the Fabric Settings workbench uses, so both surfaces share one
	// interaction and one appearance.
	for _, required := range []string{"settings-switch", "settings-switch-track", "settings-switch-state"} {
		if !strings.Contains(body, required) {
			t.Fatalf("the hardening switch no longer uses the shared primitive: %s missing", required)
		}
	}
	// A control that cannot be administrated at runtime must state that in words.
	if !strings.Contains(body, "hardening.notRuntimeAdministrable") {
		t.Fatal("a non-administrable control no longer explains why it has no switch")
	}
}
