// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package compliance

// AP A: ISO/IEC 27001:2022 Annex A (technical controls and interfaces) and a
// compact BSI IT-Grundschutz DACH view. ISO certifies the operator's ISMS, not
// this software; the mapping only projects the technical controls that exist.

import (
	"fmt"
	"strings"
)

func ISO27001Framework() FrameworkSpec {
	return FrameworkSpec{
		ID:    "iso27001",
		Name:  "ISO/IEC 27001:2022 (Annex A, technische Kontrollen)",
		Scope: "Technische Annex-A-Kontrollen mit direkter Live-Evidenz. Die ISMS-Zertifizierung und organisatorische Kontrollen verbleiben beim Betreiber.",
		Controls: []ControlSpec{
			{
				ID: "A.5.24", Reference: "ISO/IEC 27001:2022 A.5.24", Requirement: "Planung und Vorbereitung der Behandlung von Informationssicherheitsvorfällen",
				Refs: []ControlRef{View("XDR-Regeln & Response", "forensics"), View("Lockdown", "lockdown")},
				evaluate: func(f Facts) (Level, string) {
					if !f.XDREnabled {
						return LevelUnavailable, "XDR deaktiviert"
					}
					if f.XDRDegraded {
						return LevelDegraded, fmt.Sprintf("xdr degraded: %s", f.XDRReason)
					}
					return LevelVerified, fmt.Sprintf("XDR aktiv (mode=%s), Response-/Lockdown-Projektion verfügbar", f.XDRMode)
				},
			},
			{
				ID: "A.5.25", Reference: "ISO/IEC 27001:2022 A.5.25", Requirement: "Bewertung und Entscheidung über Informationssicherheitsvorfälle",
				Refs: []ControlRef{View("Incidents", "forensics"), View("Cases", "cases")},
				evaluate: func(f Facts) (Level, string) {
					if !f.CasesHealthy {
						return LevelDegraded, "Security-Case-Store meldet Integritätsproblem"
					}
					return LevelVerified, fmt.Sprintf("Case-Engine healthy, offene Cases=%d, kritische Incidents=%d; Bewertung durch Operator/Playbooks (ORG_REQUIRED-Anteil)", f.CasesOpen, f.IncidentsCritical)
				},
			},
			{
				ID: "A.5.26", Reference: "ISO/IEC 27001:2022 A.5.26", Requirement: "Reaktion auf Informationssicherheitsvorfälle",
				Refs: []ControlRef{View("Response-Engine", "protection"), View("Evidence", "forensics")},
				evaluate: func(f Facts) (Level, string) {
					if !f.EvidenceHealthy {
						return LevelPartial, "Response vorhanden, Evidence-Kette nicht verifiziert"
					}
					return LevelVerified, fmt.Sprintf("aktive Response-Pfade (block/quarantine/lockdown) + Evidence-Ledger healthy (records=%d)", f.EvidenceRecords)
				},
			},
			{
				ID: "A.5.27", Reference: "ISO/IEC 27001:2022 A.5.27", Requirement: "Lernen aus Informationssicherheitsvorfällen",
				Refs: []ControlRef{View("Attack Stories", "forensics"), View("Compliance-Dossier", "compliance")},
				evaluate: func(f Facts) (Level, string) {
					return LevelPartial, "Forensische Aufbereitung (Attack Stories, Incident-Log, signiertes Prüfer-Dossier) ist technisch vorhanden; lessons-learned-Prozess ist ORG_REQUIRED."
				},
			},
			{
				ID: "A.5.28", Reference: "ISO/IEC 27001:2022 A.5.28", Requirement: "Sammlung von Beweismitteln",
				Refs: []ControlRef{View("Evidence Verify", "forensics"), View("Witness", "integrity")},
				evaluate: func(f Facts) (Level, string) {
					if !f.EvidenceEnabled {
						return LevelUnavailable, "Evidence-Ledger nicht aktiviert"
					}
					if !f.EvidenceHealthy {
						return LevelDegraded, "Evidence-Kette nicht healthy"
					}
					return LevelVerified, fmt.Sprintf("evidence healthy, scope=%s, records=%d, audit-key=%t", f.EvidenceScope, f.EvidenceRecords, f.AuditKeyFingerprint != "")
				},
			},
			{
				ID: "A.5.31", Reference: "ISO/IEC 27001:2022 A.5.31", Requirement: "Gesetzliche, regulatorische und vertragliche Anforderungen",
				Refs: []ControlRef{View("Compliance-Status", "compliance")},
				evaluate: func(Facts) (Level, string) {
					return LevelPartial, "Live-Mapping auf NIS2/BSIG/ISO/BSI und §-32-Meldefristen vorhanden; die rechtliche Bewertung konkreter Betreiberpflichten ist ORG_REQUIRED."
				},
			},
			{
				ID: "A.8.5", Reference: "ISO/IEC 27001:2022 A.8.5", Requirement: "Sichere Authentifizierung",
				Refs: []ControlRef{View("RBAC/Step-Up", "settings"), View("Credential Guard", "antispyware")},
				evaluate: func(f Facts) (Level, string) {
					reason := fmt.Sprintf("Token+RBAC, Critical-Unlock-Step-Up, Credential-Guard=%t, PQC-SSH-Admin-Kanal", f.CredentialGuard)
					if !f.CredentialGuard {
						return LevelPartial, reason + "; /etc/shadow-Guard nicht aktiv"
					}
					return LevelVerified, reason
				},
			},
			{
				ID: "A.8.7", Reference: "ISO/IEC 27001:2022 A.8.7", Requirement: "Schutz vor Schadsoftware",
				Refs: []ControlRef{View("Titan Exec-Gate", "protection"), View("Fanotify/Malware", "antispyware"), View("Ransom-Schutz", "antispyware")},
				evaluate: func(f Facts) (Level, string) {
					reason := fmt.Sprintf("titan-exec=%t, ransom-sensor=%t, credential-guard=%t, malware-/exec-inode-Pfade aktiv", f.TitanExecActive, f.RansomSensor, f.CredentialGuard)
					if !f.TitanExecActive {
						return LevelPartial, reason + "; Titan-Exec-Gate nicht als aktiv projiziert"
					}
					return LevelVerified, reason
				},
			},
			{
				ID: "A.8.8", Reference: "ISO/IEC 27001:2022 A.8.8", Requirement: "Management technischer Schwachstellen",
				Refs: []ControlRef{View("Package Integrity", "integrity"), View("Release-Readiness", "overview"), View("Hardening", "hardening")},
				evaluate: func(f Facts) (Level, string) {
					if f.PackageModified > 0 || f.PackageMissing > 0 {
						return LevelDegraded, fmt.Sprintf("package-integrity: modified=%d missing=%d", f.PackageModified, f.PackageMissing)
					}
					if !f.PackageSupported {
						return LevelPartial, "Paketdatenbank auf diesem Host nicht unterstützt; Schwachstellenmanagement ORG-/extern"
					}
					return LevelVerified, fmt.Sprintf("package-integrity supported, modified=0 missing=0; Release-Blocker=%d", len(f.ReleaseBlockers))
				},
			},
			{
				ID: "A.8.9", Reference: "ISO/IEC 27001:2022 A.8.9", Requirement: "Konfigurationsmanagement",
				Refs: []ControlRef{View("FIM", "integrity"), View("Policy/Transactions", "policy"), View("Hardening-Posture", "hardening")},
				evaluate: func(f Facts) (Level, string) {
					if !f.FIMEnabled {
						return LevelUnavailable, "FIM deaktiviert"
					}
					if strings.EqualFold(f.FIMHealth, "TAMPERED") {
						return LevelDegraded, "FIM meldet TAMPERED"
					}
					return LevelVerified, fmt.Sprintf("FIM=%s, signierte Policy/Settings, Hardening-Posture=%s", f.FIMHealth, f.ProtectionLevel)
				},
			},
			{
				ID: "A.8.15", Reference: "ISO/IEC 27001:2022 A.8.15", Requirement: "Protokollierung",
				Refs: []ControlRef{View("Evidence Ledger", "forensics"), View("XDR-Incident-Log", "forensics")},
				evaluate: func(f Facts) (Level, string) {
					if !f.EvidenceHealthy {
						return LevelDegraded, "Evidence-/Incident-Protokollierung nicht healthy"
					}
					return LevelVerified, fmt.Sprintf("manipulationserkennbare Evidence-Kette (Ed25519+hybrid PQC), records=%d, scope=%s", f.EvidenceRecords, f.EvidenceScope)
				},
			},
			{
				ID: "A.8.16", Reference: "ISO/IEC 27001:2022 A.8.16", Requirement: "Überwachungsaktivitäten",
				Refs: []ControlRef{View("XDR-Sensor", "overview"), View("L7/TLS-Sensor", "l7"), View("Kernel-Hooks", "protection")},
				evaluate: func(f Facts) (Level, string) {
					if !f.XDREnabled {
						return LevelUnavailable, "XDR deaktiviert"
					}
					if f.XDRDegraded {
						return LevelDegraded, "XDR-Überwachung degraded"
					}
					return LevelVerified, fmt.Sprintf("XDR sensor=%s, credential-guard=%t, ransom=%t", f.XDRSensor, f.CredentialGuard, f.RansomSensor)
				},
			},
			{
				ID: "A.8.20", Reference: "ISO/IEC 27001:2022 A.8.20", Requirement: "Netzwerksicherheit",
				Refs: []ControlRef{View("XDP/Styx", "protection"), View("Kinetic Blocks", "overview")},
				evaluate: func(f Facts) (Level, string) {
					reason := "eBPF/XDP-Ingress, StyX-Egress und Kinetic-Blocks sind technisch vorhanden"
					if f.XDRDegraded {
						return LevelPartial, reason + "; XDR degraded, Enforcement fail-safe"
					}
					return LevelVerified, reason
				},
			},
			{
				ID: "A.8.21", Reference: "ISO/IEC 27001:2022 A.8.21", Requirement: "Sicherheit von Netzwerkdiensten",
				Refs: []ControlRef{View("L7/TLS", "l7"), View("Web-Exposure", "hardening")},
				evaluate: func(f Facts) (Level, string) {
					if strings.EqualFold(f.Enforcement, "observe") {
						return LevelPartial, "L7-/TLS-Sensor vorhanden, Enforcement im Beobachtungsmodus"
					}
					return LevelVerified, "L7-/TLS-Sensor und Web-Exposure-Posture aktiv"
				},
			},
			{
				ID: "A.8.22", Reference: "ISO/IEC 27001:2022 A.8.22", Requirement: "Segregierung von Netzwerken",
				Refs: []ControlRef{View("Cells/Cgroups", "protection"), View("XDP/Styx", "protection")},
				evaluate: func(f Facts) (Level, string) {
					return LevelPartial, "Gaia-Cells/cgroup-Scopes und Network-Policies vorhanden; physische/Netzsegmentierung ist ORG_REQUIRED."
				},
			},
			{
				ID: "A.8.24", Reference: "ISO/IEC 27001:2022 A.8.24", Requirement: "Einsatz von Kryptografie",
				Refs: []ControlRef{View("PQC-Hybrid", "updates"), View("Evidence-Krypto", "forensics")},
				evaluate: func(f Facts) (Level, string) {
					if !f.EvidenceHealthy {
						return LevelPartial, "Krypto-Primitive vorhanden, Nachweiskette nicht verifiziert"
					}
					return LevelVerified, "AES-256-GCM-AAD, Argon2id, Ed25519, hybrid ML-DSA-87/SLH-DSA, PQC-SSH"
				},
			},
			{
				ID: "A.8.32", Reference: "ISO/IEC 27001:2022 A.8.32", Requirement: "Änderungsmanagement",
				Refs: []ControlRef{View("A/B-Updater", "updates"), View("Signed Window", "updates")},
				evaluate: func(f Facts) (Level, string) {
					if f.UpdaterCurrent == "" && !f.UpdateWindowRecent {
						return LevelPartial, "A/B-Updater nicht als installiert projizierbar"
					}
					return LevelVerified, fmt.Sprintf("signierter A/B-Update-Pfad, Health-Gate+Rollback, current=%q previous=%q", f.UpdaterCurrent, f.UpdaterPrevious)
				},
			},
		},
	}
}

func BSIGrundschutzFramework() FrameworkSpec {
	return FrameworkSpec{
		ID:    "bsi_grundschutz",
		Name:  "BSI IT-Grundschutz (DACH-Kompaktmapping)",
		Scope: "Kompakte Zuordnung zu SYS.1.1, SYS.1.3, OPS.1.1.5 und DER.2.1; kein vollständiges Grundschutz-Audit.",
		Controls: []ControlSpec{
			{
				ID: "SYS.1.1", Reference: "BSI IT-Grundschutz SYS.1.1 (Allgemeiner Server)", Requirement: "Allgemeiner Server: sichere Konfiguration und Schutz der Systemressourcen",
				Refs: []ControlRef{View("Hardening-Posture", "hardening"), View("FIM/Policy", "integrity")},
				evaluate: func(f Facts) (Level, string) {
					if !f.ProtectionEffective {
						return LevelDegraded, fmt.Sprintf("Schutzstatus nicht effective (level=%s, gaps=%d)", f.ProtectionLevel, len(f.ProtectionGaps))
					}
					return LevelVerified, fmt.Sprintf("Posture=%s, FIM=%s, signierte Konfiguration/Policy", f.ProtectionLevel, f.FIMHealth)
				},
			},
			{
				ID: "SYS.1.3", Reference: "BSI IT-Grundschutz SYS.1.3 (Linux- und Unix-Server)", Requirement: "Linux-/Unix-Server: Härtung, Rechte- und Exec-Kontrolle",
				Refs: []ControlRef{View("Titan Exec-Gate", "protection"), View("Credential Guard", "antispyware"), View("Sysctl-Hardening", "hardening")},
				evaluate: func(f Facts) (Level, string) {
					if !f.CredentialGuard || !f.TitanExecActive {
						return LevelPartial, fmt.Sprintf("credential-guard=%t, titan-exec=%t; einzelne Exec-/Credential-Kontrollen nicht aktiv", f.CredentialGuard, f.TitanExecActive)
					}
					return LevelVerified, "Credential-Guard, Titan-Exec-Gate, Sysctl-/Kernel-Härtung aktiv"
				},
			},
			{
				ID: "OPS.1.1.5", Reference: "BSI IT-Grundschutz OPS.1.1.5 (Protokollierung)", Requirement: "Protokollierung: fälschungssichere, vollständige Sicherheitsprotokolle",
				Refs: []ControlRef{View("Evidence Ledger", "forensics"), View("Witness", "integrity"), View("Log-Rotation", "integrity")},
				evaluate: func(f Facts) (Level, string) {
					if !f.EvidenceHealthy {
						return LevelDegraded, "Evidence-Kette nicht healthy"
					}
					return LevelVerified, fmt.Sprintf("hash-verkettetes, signiertes Evidence-Ledger (records=%d), Rotation/Retention konfiguriert", f.EvidenceRecords)
				},
			},
			{
				ID: "DER.2.1", Reference: "BSI IT-Grundschutz DER.2.1 (Behandlung von Sicherheitsvorfällen)", Requirement: "Sicherheitsvorfälle erkennen, behandeln und melden",
				Refs: []ControlRef{View("XDR-Incidents", "forensics"), View("§ 32 Meldehelfer", "compliance"), View("Cases", "cases")},
				evaluate: func(f Facts) (Level, string) {
					if !f.XDREnabled {
						return LevelUnavailable, "XDR deaktiviert"
					}
					if f.XDRDegraded {
						return LevelDegraded, "XDR degraded: Erkennung/Response fail-safe"
					}
					return LevelVerified, fmt.Sprintf("XDR + Cases + §-32/Art.-23-Meldefristen-Watchdog (24h/72h/30d); organisatorischer Melde-/Übungsprozess ORG_REQUIRED, kritische Incidents=%d", f.IncidentsCritical)
				},
			},
		},
	}
}
