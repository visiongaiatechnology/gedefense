// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package main

import xdrcore "github.com/visiongaiatechnology/gedefense/control/internal/xdr/core"

type xdrCommandRuleView = xdrcore.CommandRuleView
type incidentRecoveryManifest = xdrcore.IncidentRecoveryManifest

func newXDRBaselineForTest(profiles map[string]BaselineProfile, parents ...map[string]map[string]struct{}) *XDRBaseline {
	return xdrcore.NewBaselineForTest(profiles, parents...)
}

func setRansomMaintenanceProbeForTest(fn func(int) (string, bool)) func() {
	return xdrcore.SetRansomMaintenanceProbeForTest(fn)
}

func setRansomProcExeHookForTest(fn func(int) (string, error)) func() {
	return xdrcore.SetRansomProcExeHookForTest(fn)
}

func setPanelMaintenanceProbeForTest(fn func(int) (string, bool)) func() {
	return xdrcore.SetPanelMaintenanceProbeForTest(fn)
}

func setCoreSystemdServiceProbeForTest(fn func(int) (string, bool)) func() {
	return xdrcore.SetCoreSystemdServiceProbeForTest(fn)
}

func verifyIncidentRecordMAC(record incidentRecord, masterKey []byte, previous string, payload []byte) error {
	return xdrcore.VerifyIncidentRecordMAC(record, masterKey, previous, payload)
}
