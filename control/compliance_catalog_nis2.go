// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package main

// AP A: NIS2 Art. 21(2) / § 30 Abs. 2 BSIG (NIS2UmsuCG) — all ten minimum
// measures. § 32 reporting duties are handled by the incident watchdog, not as
// a technical control.

import (
	"fmt"
	"strings"
)

func nis2BSIGFramework() complianceFrameworkSpec {
	return complianceFrameworkSpec{
		ID:    "nis2_bsig",
		Name:  "NIS2 / § 30 BSIG (NIS2UmsuCG)",
		Scope: "Technische Mindestmaßnahmen nach Art. 21(2) NIS2 / § 30 Abs. 2 BSIG; organisatorische Pflichten bleiben ORG_REQUIRED.",
		Controls: []complianceControlSpec{
			{
				ID: "BSIG-30-01", Reference: "§ 30 Abs. 2 Nr. 1 BSIG / Art. 21(2)(a) NIS2",
				Requirement: "Risikoanalyse und Sicherheit für Informationssysteme",
				Refs:        []complianceControlRef{complianceView("Release-Phase & Readiness", "overview"), complianceView("Hardening-Posture", "hardening"), complianceView("Schutzstatus", "protection")},
				evaluate: func(f complianceFacts) (ComplianceLevel, string) {
					if f.Phase == "" {
						return complianceUnavailable, "Release-/Schutzstatus nicht verfügbar"
					}
					reason := fmt.Sprintf("release.phase=%s ready=%t, enforcement=%s, protection=%s (gaps=%d)", f.Phase, f.ReleaseReady, f.Enforcement, f.ProtectionLevel, len(f.ProtectionGaps))
					if !f.ProtectionEffective || len(f.ProtectionGaps) > 0 {
						return complianceDegraded, reason + "; Schutzlücken gemeldet"
					}
					if !f.ReleaseReady || strings.EqualFold(f.Enforcement, "observe") {
						return compliancePartial, reason + "; Beobachtungsmodus oder Release nicht ready"
					}
					return complianceVerified, reason
				},
			},
			{
				ID: "BSIG-30-02", Reference: "§ 30 Abs. 2 Nr. 2 BSIG / Art. 21(2)(b) NIS2",
				Requirement: "Bewältigung von Sicherheitsvorfällen",
				Refs:        []complianceControlRef{complianceView("XDR & Incident-Response", "forensics"), complianceView("Security Cases", "cases"), complianceView("Emergency Lockdown", "lockdown")},
				evaluate: func(f complianceFacts) (ComplianceLevel, string) {
					if !f.XDREnabled {
						return complianceUnavailable, "XDR ist nicht aktiviert"
					}
					reason := fmt.Sprintf("xdr enabled mode=%s degraded=%t, incidents_critical=%d, cases_open=%d, cases_healthy=%t, lockdown_active=%t", f.XDRMode, f.XDRDegraded, f.IncidentsCritical, f.CasesOpen, f.CasesHealthy, f.LockdownActive)
					if f.XDRDegraded || !f.CasesHealthy {
						return complianceDegraded, reason + "; automatische Antwort ist fail-safe degradiert"
					}
					if !f.RansomSensor || !f.CredentialGuard {
						return compliancePartial, reason + "; einzelne Kernel-Sensoren nicht aktiv"
					}
					return complianceVerified, reason
				},
			},
			{
				ID: "BSIG-30-03", Reference: "§ 30 Abs. 2 Nr. 3 BSIG / Art. 21(2)(c) NIS2",
				Requirement: "Betriebskontinuität, Backup und Wiederherstellung",
				Refs:        []complianceControlRef{complianceView("A/B-Slots & Rollback", "updates"), complianceView("Transactions", "policy"), complianceView("Chronos", "integrity")},
				evaluate: func(f complianceFacts) (ComplianceLevel, string) {
					reason := fmt.Sprintf("A/B/signed-update: supported=%t, current=%q previous=%q; lokale Transaktions-/Chronos-Rollbacks vorhanden. Externes Offsite-App-/DB-Backup, Restore-Tests und Notfallhandbuch sind ORG_REQUIRED beim Betreiber.", f.UpdateWindowRecent, f.UpdaterCurrent, f.UpdaterPrevious)
					if f.UpdaterCurrent == "" && f.UpdaterPrevious == "" {
						return compliancePartial, "kein A/B-Slot auf diesem Host projizierbar; " + reason
					}
					return compliancePartial, reason
				},
			},
			{
				ID: "BSIG-30-04", Reference: "§ 30 Abs. 2 Nr. 4 BSIG / Art. 21(2)(d) NIS2",
				Requirement: "Sicherheit der Lieferkette",
				Refs:        []complianceControlRef{complianceView("Package Integrity", "integrity"), complianceView("SBOM & Release-Manifest", "updates"), complianceView("TUF-Feeds", "feeds")},
				evaluate: func(f complianceFacts) (ComplianceLevel, string) {
					reason := fmt.Sprintf("package-integrity available=%t supported=%t modified=%d missing=%d, sbom=%t, release-manifest=%t, tuf-full-sync=%s", f.PackageAvailable, f.PackageSupported, f.PackageModified, f.PackageMissing, f.SBOMSHA256 != "", f.ReleaseManifest, f.TUFLastFullSync.Format("2006-01-02T15:04:05Z07:00"))
					if f.PackageModified > 0 || f.PackageMissing > 0 {
						return complianceDegraded, reason + "; Paketabweichungen gemeldet"
					}
					if !f.PackageAvailable || f.SBOMSHA256 == "" || !f.ReleaseManifest {
						return compliancePartial, reason
					}
					return complianceVerified, reason
				},
			},
			{
				ID: "BSIG-30-05", Reference: "§ 30 Abs. 2 Nr. 5 BSIG / Art. 21(2)(e) NIS2",
				Requirement: "Sicherheit bei Erwerb, Entwicklung und Wartung inkl. Schwachstellenmanagement",
				Refs:        []complianceControlRef{complianceView("A/B-Updater & Preflight", "updates"), complianceView("Package Integrity", "integrity"), complianceView("Kernel-Exposure", "hardening")},
				evaluate: func(f complianceFacts) (ComplianceLevel, string) {
					reason := fmt.Sprintf("signed update window=%t, A/B current=%q previous=%q, package scanner supported=%t, release-ready=%t, blockers=%d", f.UpdateWindowRecent, f.UpdaterCurrent, f.UpdaterPrevious, f.PackageSupported, f.ReleaseReady, len(f.ReleaseBlockers))
					if f.UpdaterCurrent == "" && !f.UpdateWindowRecent {
						return compliancePartial, reason + "; Updater nicht als installiert projizierbar"
					}
					if !f.ReleaseReady {
						return compliancePartial, reason + "; Release nicht ready"
					}
					return complianceVerified, reason
				},
			},
			{
				ID: "BSIG-30-06", Reference: "§ 30 Abs. 2 Nr. 6 BSIG / Art. 21(2)(f) NIS2",
				Requirement: "Bewertung der Wirksamkeit der Maßnahmen",
				Refs:        []complianceControlRef{complianceView("FIM", "integrity"), complianceView("Evidence Verify", "forensics"), complianceView("AP-0 SelfGuard", "antispyware"), complianceView("Boot-Trust", "hardening")},
				evaluate: func(f complianceFacts) (ComplianceLevel, string) {
					reason := fmt.Sprintf("fim=%s enabled=%t, evidence healthy=%t scope=%s records=%d, ap0=%s bpffs=%t pins=%t canary=%t, boot=%s", f.FIMHealth, f.FIMEnabled, f.EvidenceHealthy, f.EvidenceScope, f.EvidenceRecords, f.AP0State, f.AP0BPFFSOK, f.AP0PinsOK, f.AP0CanaryOK, f.BootStatus)
					if !f.FIMEnabled || !f.EvidenceEnabled {
						return complianceUnavailable, reason + "; FIM/Evidence nicht aktiviert"
					}
					if strings.EqualFold(f.FIMHealth, "TAMPERED") || !f.EvidenceHealthy || !f.AP0PinsOK {
						return complianceDegraded, reason
					}
					if !strings.EqualFold(f.FIMHealth, "VERIFIED") && !strings.EqualFold(f.FIMHealth, "HEALTHY") {
						return compliancePartial, reason
					}
					return complianceVerified, reason
				},
			},
			{
				ID: "BSIG-30-07", Reference: "§ 30 Abs. 2 Nr. 7 BSIG / Art. 21(2)(g) NIS2",
				Requirement: "Cyberhygiene und Schulungen",
				Refs:        []complianceControlRef{complianceView("Posture & Gaps", "hardening"), complianceView("Policy", "policy")},
				evaluate: func(complianceFacts) (ComplianceLevel, string) {
					return complianceOrgRequired, "ORG_REQUIRED: Schulungsplan, Sicherheitsbewusstsein und Hygiene-Prozesse der Organisation; GeDefense liefert nur technische Posture/Hygiene-Evidenz."
				},
			},
			{
				ID: "BSIG-30-08", Reference: "§ 30 Abs. 2 Nr. 8 BSIG / Art. 21(2)(h) NIS2",
				Requirement: "Einsatz von Kryptografie und Verschlüsselung",
				Refs:        []complianceControlRef{complianceView("Evidence-Kette & Schlüssel", "forensics"), complianceView("PQC/Hybrid-Signaturen", "updates"), complianceView("TLS-Sensor", "l7")},
				evaluate: func(f complianceFacts) (ComplianceLevel, string) {
					reason := fmt.Sprintf("AES-256-GCM-AAD (Evidence/Storage), Argon2id (Token-At-Rest), Ed25519 + ML-DSA-87/SLH-DSA Hybrid-Signaturen, signierte TUF-Feeds; evidence healthy=%t, audit-key-fingerprint=%t", f.EvidenceHealthy, f.AuditKeyFingerprint != "")
					if !f.EvidenceHealthy || f.AuditKeyFingerprint == "" {
						return compliancePartial, reason + "; Krypto-Nachweiskette nicht vollständig verifiziert"
					}
					return complianceVerified, reason
				},
			},
			{
				ID: "BSIG-30-09", Reference: "§ 30 Abs. 2 Nr. 9 BSIG / Art. 21(2)(i) NIS2",
				Requirement: "Personalsicherheit, Zugriffskontrolle und Anlagenmanagement",
				Refs:        []complianceControlRef{complianceView("RBAC & Critical-Unlock", "settings"), complianceView("Credential Guard", "antispyware"), complianceView("Exec-Inode/Titan", "protection"), complianceView("USB/PCIe-Lockdown", "lockdown")},
				evaluate: func(f complianceFacts) (ComplianceLevel, string) {
					reason := fmt.Sprintf("rbac=%t, local step-up active, credential-guard=%t, titan-exec=%t, lockdown-projection=%t", f.RBACEnabled, f.CredentialGuard, f.TitanExecActive, f.LockdownActive)
					if !f.CredentialGuard || !f.TitanExecActive {
						return compliancePartial, reason + "; einzelne Zugriffs-/Exec-Kontrollen nicht aktiv"
					}
					return complianceVerified, reason
				},
			},
			{
				ID: "BSIG-30-10", Reference: "§ 30 Abs. 2 Nr. 10 BSIG / Art. 21(2)(j) NIS2",
				Requirement: "Multi-Faktor-Authentifizierung und sichere Kommunikation",
				Refs:        []complianceControlRef{complianceView("Gateway & TLS", "settings"), complianceView("RBAC", "settings"), complianceView("PQC-SSH", "settings")},
				evaluate: func(complianceFacts) (ComplianceLevel, string) {
					return compliancePartial, "PARTIAL: GeDefense stellt Token+RBAC sowie lokale Critical-Unlock-Step-Up bereit; natives TOTP/WebAuthn/OIDC-SSO im Gateway ist nicht implementiert. MFA muss vorgelagert (Reverse-Proxy/SSO) oder organisatorisch ORG_REQUIRED erbracht werden. PQC-SSH (ML-KEM-1024/ML-DSA-87-Gateway, ML-KEM-768/ML-DSA-44-OpenSSH) schützt den Administrationskanal."
				},
			},
		},
	}
}
