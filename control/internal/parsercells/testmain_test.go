// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package parsercells

// Welle 3D-4 (S4e): TestMain installs the two deterministic settings validators
// the default runtime document needs (feed source URL, extra advisories). The
// root composition registers the real engine callbacks in settings_adapter.go;
// Layer-3 tests must not import the root, so they register minimal equivalents
// exactly like internal/witness and internal/settings' own test fixture.

import (
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"testing"

	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

func TestMain(m *testing.M) {
	settings.RegisterRuntimeHooks(settings.RuntimeHooks{
		ValidateFeedSourceURL: func(raw string) error {
			u, err := url.Parse(raw)
			if err != nil {
				return err
			}
			if u.Scheme != "https" || u.Host == "" {
				return errors.New("unit hook: https feed URL required")
			}
			return nil
		},
		ValidateExtraAdvisories: func(raw json.RawMessage) error {
			var items []json.RawMessage
			return json.Unmarshal(raw, &items)
		},
	})
	os.Exit(m.Run())
}
