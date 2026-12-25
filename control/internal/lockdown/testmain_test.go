// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package lockdown

// Welle 3D-5 (S4f): Layer-3 tests cannot import the root composition, so they
// register the two deterministic settings validators the default runtime
// document needs, exactly like internal/parsercells and internal/witness.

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
