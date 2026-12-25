# ADR 0001 — Dual-Verify für die PQC-Migration (Evidence/Policy/Permits)

- **Status:** akzeptiert, umgesetzt (6.4.x); Welle-6-Dokumentation
- **Kontext:** GeDefense signiert Evidence-Records, Policy-Dokumente, Permits und Release-Manifeste. Ein Big-Bang-Wechsel von Ed25519 auf ML-DSA-87 würde bestehende Ledger/Manifeste unlesbar machen und Rollbacks unmöglich machen.
- **Entscheidung:** **Dual-Verify** mit explizitem Schema-/Version-Token:
  - Neue schreibende Pfade verwenden ML-DSA-87 in den jeweiligen Domänen (z. B. Evidence Ledger v2); V1-Ed25519-Datensätze bleiben nur innerhalb eines befristeten, konfigurierbaren Legacy-Fensters lesbar.
  - Das Fenster ist fail-closed: Ist Legacy deaktiviert, wird ein V1-Objekt abgelehnt; ein Downgrade wird nicht still akzeptiert. Die Unterscheidung erfolgt über Schema/Version und Domänen-Trennung, nicht über „best effort“-Probieren.
  - PQC-Signatur/Verifikation und Ed25519-Fallback sind getrennte Code-Pfade mit eigenen Tests/Testvektoren; KDF-/Storage-Hüllen binden Schema, Zweck, Pfad, Sequenz und Node über AAD.
- **Konsequenzen:** +Kompatibilität für Bestandsdaten; −komplexere Verifikation und Schlüsselverwaltung. Legacy-Fenster müssen inventarisiert und rechtzeitig geschlossen werden. Sentinel-/Downgrade-Regeln sind Audit-Anker.
- **Belege:** `control/internal/evidence/`, `control/internal/secguard/`, `pqc/`, Root-`pqc_*_test.go`, [docs/security/CRYPTOGRAPHY.md](../../security/CRYPTOGRAPHY.md), [MAC-AND-KDF-MIGRATION.md](../../MAC-AND-KDF-MIGRATION.md).
