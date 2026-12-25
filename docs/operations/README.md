# Betrieb, Build & Releases

**Zweck:** Einstieg in Betrieb, Inbetriebnahme, Build, Migration, CI-Policy, Release-Historie und Roadmap. Die Runbooks und Release-Notes sind versionsbezogen; bei Widerspruch gilt der aktuelle Quellcode.

| Dokument | Inhalt |
| --- | --- |
| [`OPERATIONS.md`](OPERATIONS.md) | Operations Runbook für die Production Beta: Betriebsgrundsatz, Installation, Health-Endpunkte, Diagnose und Recovery. |
| [`ONECLICK-INSTALL.md`](ONECLICK-INSTALL.md) | One-Click-Installer: signierte Artefakte, transaktionale Installation, Verifikation und Rollback. |
| [`BUILD-RUNBOOK.md`](BUILD-RUNBOOK.md) | Build- und Validierungslauf: Go/Node-Tests, Rust-/eBPF-Build und Release-Gates. |
| [`MIGRATION-NOTES.md`](MIGRATION-NOTES.md) | Migrationshinweise (RC/Beta 4 → 1.0.0-beta.5, Core-IPC VGT4 und weitere Upgrade-Regeln). |
| [`CI-POLICY.md`](CI-POLICY.md) | CI-/Release-Policy: zulässige CI-Aufgaben, Digest-/SHA-Pinning und Offline-Produktionsrelease. |
| [`RELEASE-NOTES.md`](RELEASE-NOTES.md) | Versionsbezogene Release-Notes (aktuell 6.4.5) inklusive Verifikationsstand und ehrlicher `NOT_TESTED`-Punkte. |
| [`ROADMAP.md`](ROADMAP.md) | Roadmap nach Beta v4: nächste Schritte für 1.0-Hardening, 1.1 und spätere Themen. |

**Angrenzend im `docs/`-Wurzelbaum:** [`INSTALLATION.md`](../INSTALLATION.md) · [`CONFIGURATION.md`](../CONFIGURATION.md) · [`TROUBLESHOOTING.md`](../TROUBLESHOOTING.md) · [`DEVELOPER-GUIDE.md`](../DEVELOPER-GUIDE.md)
**Portal:** [`docs/README.md`](../README.md)
