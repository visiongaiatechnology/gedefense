// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package witness

// Welle 3D-2 (S4c): canonical boot-posture and policy digests
// (docs/POINT4-WITNESS.md §3). Moved byte-identically from
// control/witness_checkpoint.go. The broad root BootTrustReport is mapped onto
// the narrow witness-local view in ports.go; prose fields never reach Layer 3.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
)

// witnessPostureItem is the canonical boot-posture subset: identity, verdict and digest only.
// Source paths, evidence text, summaries, cmdline snippets and operator notes are deliberately
// absent from the former.
type witnessPostureItem struct {
	ID     string `json:"id"`
	State  string `json:"state"`
	Digest string `json:"digest"`
}

// BootPostureDigest hashes the canonical boot-trust item subset {id,state,digest}.
//
// It reports "the same boot posture as last seen" without leaking what the posture was derived
// from: two hosts that differ only in cmdline text, source paths or evidence prose produce the
// same digest, while a different item state or digest changes it. Items are sorted, so a report
// that lists them in another order is still the same posture.
func BootPostureDigest(report BootTrustReport) string {
	items := make([]witnessPostureItem, 0, len(report.Items))
	for _, item := range report.Items {
		items = append(items, witnessPostureItem{ID: item.ID, State: item.State, Digest: item.Digest})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].ID != items[j].ID {
			return items[i].ID < items[j].ID
		}
		if items[i].State != items[j].State {
			return items[i].State < items[j].State
		}
		return items[i].Digest < items[j].Digest
	})
	// json.Marshal of a struct of strings cannot fail.
	data, _ := json.Marshal(items)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// PolicyDigest hashes the canonical runtime-settings JSON. The canonical form is the one the
// settings MAC already covers (UpdatedAt normalized to UTC, json.Marshal of the struct), so the
// digest names exactly the policy document the operator signed off on without carrying it.
func PolicyDigest(settings RuntimeSettings) (string, error) {
	canonical := settings
	canonical.UpdatedAt = canonical.UpdatedAt.UTC()
	data, err := json.Marshal(canonical)
	if err != nil {
		return "", fmt.Errorf("canonical runtime settings: %w", err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}
