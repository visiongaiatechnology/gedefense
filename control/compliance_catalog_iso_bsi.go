// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package main

// AP A: ISO/IEC 27001:2022 Annex A (technical controls and interfaces) and a
// compact BSI IT-Grundschutz DACH view. ISO certifies the operator's ISMS, not
// this software; the mapping only projects the technical controls that exist.

import (
	"fmt"
	"strings"
)

func iso27001Framework() complianceFrameworkSpec {
	return complianceFrameworkSpec{
		ID:    "iso27001",
		Name:  "ISO/IEC 27001:2022 (Annex A, technische Kontrollen)",
		Scope: "Technische Annex-A-Kontrollen mit direkter Live-Evidenz. Die ISMS-Zertifizierung und organisatorische Kontrollen verbleiben beim Betreiber.",
		Controls: []complianceControlSpec{
			{
				ID: "A.5.24", Reference: "ISO/IEC 27001:2022 A.5.24", Requirement: "Planung und Vorbereitung der Behandlung von Informationssicherheitsvorfällen",
				Refs: []complianceControlRef{complianceView("XDR-Regeln & Response", "forensics"), complianceView("Lockdown", "lockdown")},
				evaluate: func(f complianceFacts) (ComplianceLevel, string) {
					if !f.XDREnabled {
						return complianceUnavailable, "XDR deaktiviert"
					}
					if f.XDRDegraded {
						return complianceDegraded, fmt.Sprintf("xdr degraded: %s", f.XDRReason)
					}
					return complianceVerified, fmt.Sprintf("XDR aktiv (mode=%s), Response-/Lockdown-Projektion verfügbar", f.XDRMode)
				},
			},
			{
				ID: "A.5.25", Reference: "ISO/IEC 27001:2022 A.5.25", Requirement: "Bewertung und Entscheidung über Informationssicherheitsvorfälle",
				Refs: []complianceControlRef{complianceView("Incidents", "forensics"), complianceView("Cases", "cases")},
				evaluate: func(f complianceFacts) (ComplianceLevel, string) {
					if !f.CasesHealthy {
						return complianceDegraded, "Security-Case-Store meldet Integritätsproblem"
					}
					return complianceVerified, fmt.Sprintf("Case-Engine healthy, offene Cases=%d, kritische Incidents=%d; Bewertung durch Operator/Playbooks (ORG_REQUIRED-Anteil)", f.CasesOpen, f.IncidentsCritical)
				},
			},
			{
				ID: "A.5.26", Reference: "ISO/IEC 27001:2022 A.5.26", Requirement: "Reaktion auf Informationssicherheitsvorfälle",
				Refs: []complianceControlRef{complianceView("Response-Engine", "protection"), complianceView("Evidence", "forensics")},
				evaluate: func(f complianceFacts) (ComplianceLevel, string) {
					if !f.EvidenceHealthy {
						return compliancePartial, "Response vorhanden, Evidence-Kette nicht verifiziert"
					}
					return complianceVerified, fmt.Sprintf("aktive Response-Pfade (block/quarantine/lockdown) + Evidence-Ledger healthy (records=%d)", f.EvidenceRecords)
				},
			},
			{
				ID: "A.5.27", Reference: "ISO/IEC 27001:2022 A.5.27", Requirement: "Lernen aus Informationssicherheitsvorfällen",
				Refs: []complianceControlRef{complianceView("Attack Stories", "forensics"), complianceView("Compliance-Dossier", "compliance")},
				evaluate: func(f complianceFacts) (ComplianceLevel, string) {
					return compliancePartial, "Forensische Aufbereitung (Attack Stories, Incident-Log, signiertes Prüfer-Dossier) ist technisch vorhanden; lessons-learned-Prozess ist ORG_REQUIRED."
				},
			},
			{
				ID: "A.5.28", Reference: "ISO/IEC 27001:2022 A.5.28", Requirement: "Sammlung von Beweismitteln",
				Refs: []complianceControlRef{complianceView("Evidence Verify", "forensics"), complianceView("Witness", "integrity")},
				evaluate: func(f complianceFacts) (ComplianceLevel, string) {
					if !f.EvidenceEnabled {
						return complianceUnavailable, "Evidence-Ledger nicht aktiviert"
					}
					if !f.EvidenceHealthy {
						return complianceDegraded, "Evidence-Kette nicht healthy"
					}
					return complianceVerified, fmt.Sprintf("evidence healthy, scope=%s, records=%d, audit-key=%t", f.EvidenceScope, f.EvidenceRecords, f.AuditKeyFingerprint != "")
				},
			},
			{
				ID: "A.5.31", Reference: "ISO/IEC 27001:2022 A.5.31", Requirement: "Gesetzliche, regulatorische und vertragliche Anforderungen",
				Refs: []complianceControlRef{complianceView("Compliance-Status", "compliance")},
				evaluate: func(complianceFacts) (ComplianceLevel, string) {
					return compliancePartial, "Live-Mapping auf NIS2/BSIG/ISO/BSI und §-32-Meldefristen vorhanden; die rechtliche Bewertung konkreter Betreiberpflichten ist ORG_REQUIRED."
				},
			},
			{
				ID: "A.8.5", Reference: "ISO/IEC 27001:2022 A.8.5", Requirement: "Sichere Authentifizierung",
				Refs: []complianceControlRef{complianceView("RBAC/Step-Up", "settings"), complianceView("Credential Guard", "antispyware")},
				evaluate: func(f complianceFacts) (ComplianceLevel, string) {
					reason := fmt.Sprintf("Token+RBAC, Critical-Unlock-Step-Up, Credential-Guard=%t, PQC-SSH-Admin-Kanal", f.CredentialGuard)
					if !f.CredentialGuard {
						return compliancePartial, reason + "; /etc/shadow-Guard nicht aktiv"
					}
					return complianceVerified, reason
				},
			},
			{
				ID: "A.8.7", Reference: "ISO/IEC 27001:2022 A.8.7", Requirement: "Schutz vor Schadsoftware",
				Refs: []complianceControlRef{complianceView("Titan Exec-Gate", "protection"), complianceView("Fanotify/Malware", "antispyware"), complianceView("Ransom-Schutz", "antispyware")},
				evaluate: func(f complianceFacts) (ComplianceLevel, string) {
					reason := fmt.Sprintf("titan-exec=%t, ransom-sensor=%t, credential-guard=%t, malware-/exec-inode-Pfade aktiv", f.TitanExecActive, f.RansomSensor, f.CredentialGuard)
					if !f.TitanExecActive {
						return compliancePartial, reason + "; Titan-Exec-Gate nicht als aktiv projiziert"
					}
					return complianceVerified, reason
				},
			},
			{
				ID: "A.8.8", Reference: "ISO/IEC 27001:2022 A.8.8", Requirement: "Management technischer Schwachstellen",
				Refs: []complianceControlRef{complianceView("Package Integrity", "integrity"), complianceView("Release-Readiness", "overview"), complianceView("Hardening", "hardening")},
				evaluate: func(f complianceFacts) (ComplianceLevel, string) {
					if f.PackageModified > 0 || f.PackageMissing > 0 {
						return complianceDegraded, fmt.Sprintf("package-integrity: modified=%d missing=%d", f.PackageModified, f.PackageMissing)
					}
					if !f.PackageSupported {
						return compliancePartial, "Paketdatenbank auf diesem Host nicht unterstützt; Schwachstellenmanagement ORG-/extern"
					}
					return complianceVerified, fmt.Sprintf("package-integrity supported, modified=0 missing=0; Release-Blocker=%d", len(f.ReleaseBlockers))
				},
			},
			{
				ID: "A.8.9", Reference: "ISO/IEC 27001:2022 A.8.9", Requirement: "Konfigurationsmanagement",
				Refs: []complianceControlRef{complianceView("FIM", "integrity"), complianceView("Policy/Transactions", "policy"), complianceView("Hardening-Posture", "hardening")},
				evaluate: func(f complianceFacts) (ComplianceLevel, string) {
					if !f.FIMEnabled {
						return complianceUnavailable, "FIM deaktiviert"
					}
					if strings.EqualFold(f.FIMHealth, "TAMPERED") {
						return complianceDegraded, "FIM meldet TAMPERED"
					}
					return complianceVerified, fmt.Sprintf("FIM=%s, signierte Policy/Settings, Hardening-Posture=%s", f.FIMHealth, f.ProtectionLevel)
				},
			},
			{
				ID: "A.8.15", Reference: "ISO/IEC 27001:2022 A.8.15", Requirement: "Protokollierung",
				Refs: []complianceControlRef{complianceView("Evidence Ledger", "forensics"), complianceView("XDR-Incident-Log", "forensics")},
				evaluate: func(f complianceFacts) (ComplianceLevel, string) {
					if !f.EvidenceHealthy {
						return complianceDegraded, "Evidence-/Incident-Protokollierung nicht healthy"
					}
					return complianceVerified, fmt.Sprintf("manipulationserkennbare Evidence-Kette (Ed25519+hybrid PQC), records=%d, scope=%s", f.EvidenceRecords, f.EvidenceScope)
				},
			},
			{
				ID: "A.8.16", Reference: "ISO/IEC 27001:2022 A.8.16", Requirement: "Überwachungsaktivitäten",
				Refs: []complianceControlRef{complianceView("XDR-Sensor", "overview"), complianceView("L7/TLS-Sensor", "l7"), complianceView("Kernel-Hooks", "protection")},
				evaluate: func(f complianceFacts) (ComplianceLevel, string) {
					if !f.XDREnabled {
						return complianceUnavailable, "XDR deaktiviert"
					}
					if f.XDRDegraded {
						return complianceDegraded, "XDR-Überwachung degraded"
					}
					return complianceVerified, fmt.Sprintf("XDR sensor=%s, credential-guard=%t, ransom=%t", f.XDRSensor, f.CredentialGuard, f.RansomSensor)
				},
			},
			{
				ID: "A.8.20", Reference: "ISO/IEC 27001:2022 A.8.20", Requirement: "Netzwerksicherheit",
				Refs: []complianceControlRef{complianceView("XDP/Styx", "protection"), complianceView("Kinetic Blocks", "overview")},
				evaluate: func(f complianceFacts) (ComplianceLevel, string) {
					reason := "eBPF/XDP-Ingress, StyX-Egress und Kinetic-Blocks sind technisch vorhanden"
					if f.XDRDegraded {
						return compliancePartial, reason + "; XDR degraded, Enforcement fail-safe"
					}
					return complianceVerified, reason
				},
			},
			{
				ID: "A.8.21", Reference: "ISO/IEC 27001:2022 A.8.21", Requirement: "Sicherheit von Netzwerkdiensten",
				Refs: []complianceControlRef{complianceView("L7/TLS", "l7"), complianceView("Web-Exposure", "hardening")},
				evaluate: func(f complianceFacts) (ComplianceLevel, string) {
					if strings.EqualFold(f.Enforcement, "observe") {
						return compliancePartial, "L7-/TLS-Sensor vorhanden, Enforcement im Beobachtungsmodus"
					}
					return complianceVerified, "L7-/TLS-Sensor und Web-Exposure-Posture aktiv"
				},
			},
			{
				ID: "A.8.22", Reference: "ISO/IEC 27001:2022 A.8.22", Requirement: "Segregierung von Netzwerken",
				Refs: []complianceControlRef{complianceView("Cells/Cgroups", "protection"), complianceView("XDP/Styx", "protection")},
				evaluate: func(f complianceFacts) (ComplianceLevel, string) {
					return compliancePartial, "Gaia-Cells/cgroup-Scopes und Network-Policies vorhanden; physische/Netzsegmentierung ist ORG_REQUIRED."
				},
			},
			{
				ID: "A.8.24", Reference: "ISO/IEC 27001:2022 A.8.24", Requirement: "Einsatz von Kryptografie",
				Refs: []complianceControlRef{complianceView("PQC-Hybrid", "updates"), complianceView("Evidence-Krypto", "forensics")},
				evaluate: func(f complianceFacts) (ComplianceLevel, string) {
					if !f.EvidenceHealthy {
						return compliancePartial, "Krypto-Primitive vorhanden, Nachweiskette nicht verifiziert"
					}
					return complianceVerified, "AES-256-GCM-AAD, Argon2id, Ed25519, hybrid ML-DSA-87/SLH-DSA, PQC-SSH"
				},
			},
			{
				ID: "A.8.32", Reference: "ISO/IEC 27001:2022 A.8.32", Requirement: "Änderungsmanagement",
				Refs: []complianceControlRef{complianceView("A/B-Updater", "updates"), complianceView("Signed Window", "updates")},
				evaluate: func(f complianceFacts) (ComplianceLevel, string) {
					if f.UpdaterCurrent == "" && !f.UpdateWindowRecent {
						return compliancePartial, "A/B-Updater nicht als installiert projizierbar"
					}
					return complianceVerified, fmt.Sprintf("signierter A/B-Update-Pfad, Health-Gate+Rollback, current=%q previous=%q", f.UpdaterCurrent, f.UpdaterPrevious)
				},
			},
		},
	}
}

func bsiGrundschutzFramework() complianceFrameworkSpec {
	return complianceFrameworkSpec{
		ID:    "bsi_grundschutz",
		Name:  "BSI IT-Grundschutz (DACH-Kompaktmapping)",
		Scope: "Kompakte Zuordnung zu SYS.1.1, SYS.1.3, OPS.1.1.5 und DER.2.1; kein vollständiges Grundschutz-Audit.",
		Controls: []complianceControlSpec{
			{
				ID: "SYS.1.1", Reference: "BSI IT-Grundschutz SYS.1.1 (Allgemeiner Server)", Requirement: "Allgemeiner Server: sichere Konfiguration und Schutz der Systemressourcen",
				Refs: []complianceControlRef{complianceView("Hardening-Posture", "hardening"), complianceView("FIM/Policy", "integrity")},
				evaluate: func(f complianceFacts) (ComplianceLevel, string) {
					if !f.ProtectionEffective {
						return complianceDegraded, fmt.Sprintf("Schutzstatus nicht effective (level=%s, gaps=%d)", f.ProtectionLevel, len(f.ProtectionGaps))
					}
					return complianceVerified, fmt.Sprintf("Posture=%s, FIM=%s, signierte Konfiguration/Policy", f.ProtectionLevel, f.FIMHealth)
				},
			},
			{
				ID: "SYS.1.3", Reference: "BSI IT-Grundschutz SYS.1.3 (Linux- und Unix-Server)", Requirement: "Linux-/Unix-Server: Härtung, Rechte- und Exec-Kontrolle",
				Refs: []complianceControlRef{complianceView("Titan Exec-Gate", "protection"), complianceView("Credential Guard", "antispyware"), complianceView("Sysctl-Hardening", "hardening")},
				evaluate: func(f complianceFacts) (ComplianceLevel, string) {
					if !f.CredentialGuard || !f.TitanExecActive {
						return compliancePartial, fmt.Sprintf("credential-guard=%t, titan-exec=%t; einzelne Exec-/Credential-Kontrollen nicht aktiv", f.CredentialGuard, f.TitanExecActive)
					}
					return complianceVerified, "Credential-Guard, Titan-Exec-Gate, Sysctl-/Kernel-Härtung aktiv"
				},
			},
			{
				ID: "OPS.1.1.5", Reference: "BSI IT-Grundschutz OPS.1.1.5 (Protokollierung)", Requirement: "Protokollierung: fälschungssichere, vollständige Sicherheitsprotokolle",
				Refs: []complianceControlRef{complianceView("Evidence Ledger", "forensics"), complianceView("Witness", "integrity"), complianceView("Log-Rotation", "integrity")},
				evaluate: func(f complianceFacts) (ComplianceLevel, string) {
					if !f.EvidenceHealthy {
						return complianceDegraded, "Evidence-Kette nicht healthy"
					}
					return complianceVerified, fmt.Sprintf("hash-verkettetes, signiertes Evidence-Ledger (records=%d), Rotation/Retention konfiguriert", f.EvidenceRecords)
				},
			},
			{
				ID: "DER.2.1", Reference: "BSI IT-Grundschutz DER.2.1 (Behandlung von Sicherheitsvorfällen)", Requirement: "Sicherheitsvorfälle erkennen, behandeln und melden",
				Refs: []complianceControlRef{complianceView("XDR-Incidents", "forensics"), complianceView("§ 32 Meldehelfer", "compliance"), complianceView("Cases", "cases")},
				evaluate: func(f complianceFacts) (ComplianceLevel, string) {
					if !f.XDREnabled {
						return complianceUnavailable, "XDR deaktiviert"
					}
					if f.XDRDegraded {
						return complianceDegraded, "XDR degraded: Erkennung/Response fail-safe"
					}
					return complianceVerified, fmt.Sprintf("XDR + Cases + §-32/Art.-23-Meldefristen-Watchdog (24h/72h/30d); organisatorischer Melde-/Übungsprozess ORG_REQUIRED, kritische Incidents=%d", f.IncidentsCritical)
				},
			},
		},
	}
}
