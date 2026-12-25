# Release Notes

## 6.4.5 — 2026-12-20 — Kumulatives Release seit `6.4.3` (Kinetic/L7/IPC-Fixes, A/B-Updater-Fix, Go 1.27.5 & Anti-Spyware `S20`/`S21`) *(Current release)*

**`6.4.5` ist das aktuelle Public-Beta-Release auf Basis von `6.4.3`.** Da die interne Zwischenversion `6.4.4` nicht auf GitHub veröffentlicht wurde, enthält dieses Release **alle Änderungen von `6.4.3` bis `6.4.5`** gebündelt.

> **Wichtiger Upgrade-Hinweis (`<= 6.4.3` → `6.4.5`):** Bestehende Installationen bis einschließlich `6.4.3` müssen **einmalig über `VGT_GeDefense_V6_6.4.5_OneClick.run`** aktualisiert werden. Erst ab `6.4.4`/`6.4.5` ist der reparierte Web-UI-/A/B-Offline-Updater nutzbar (Behebung von `manifest toolchain mismatch` gegen `go1.27.4`, fehlendem `updates/incoming`-Staging `HTTP 503` und `ReferenceError` in `updates-render.js`).

### Highlights (`6.4.3` → `6.4.5`)
- **Kinetic Unban Reset (`BUG-01`):** `DELETE /api/v1/blocks/{id}` löscht neben dem Kernel-Block auch Kinetic-Sliding-Windows, L7-Blockfenster und Backoff-Reputation der entsperrten IP/CIDR.
- **HTTP L7 WAF → Kinetic Strikes (`BUG-02`):** Durchgesetzte HTTP-`403`-WAF-Blocks (ohne `429`) speisen `KineticEngine.IngestL7HTTPBlock`, erhöhen `l7_strikes_total` (`L7.HTTP.WAF_BLOCK`) und eskalieren Wiederholungstäter (`>= 5` in `5m`, `L7.HTTP.REPEATED_BLOCK`).
- **Core-IPC Singleton-Lock & CLI-Guard (`BUG-04` / `CHAIN-001`):** `gedefense-core` prüft CLI-Flags (`--help`/`-h`/`--version`, striktes Reject unbekannter Flags) vor dem Start und hält ein exklusives `flock(2)` auf `<socket>.lock`, sodass kein CLI-Aufruf einen laufenden `core.sock` mehr entfernt.
- **API- & Kinetic-Hygiene (`BUG-05`, `OBS-01`):** `PUT /api/v1/settings` verweist bei Modulfeldern klar auf `PUT /api/v1/settings/{module}`; `KineticResponseEngine.ExecuteDecision` dedupliziert bereits mit vergleichbarer/maximaler TTL erzwungene Blocks (`ErrAlreadyEnforced`).
- **A/B-Offline-Updater, Provisioning & `#updates`-UI (aus `6.4.4`):** Toolchain-Prüfung als Mindestversion (`>= expected`) statt exakter Gleichheit (`go`, `node`, `rust`, `rust-ebpf`, `bpf-linker`); `updates/incoming` & `updates-control` (`0700`); `asObject()`/`statusLabel()` in `control/web/updates/updates-render.js`.
- **Anti-Spyware `S20` & `S21` (aus `6.4.4`):** Low-and-Slow-Credential-/Honey-Read-Taint (`LOW_SLOW_TAINT`, `LruHashMap` `4.096` / `120 s` TTL, `KERNEL_PROBE_KIND_LOW_SLOW_OPEN = 5`, `XDR.S21.LOWSLOW_BEACON`) sowie read-only `O_NOFOLLOW`-Syslog-Saturation-/Timestamp-Skew-Watcher (`XDR.S20.LOG_SATURATION` / `xdr.log_saturation_skew`).
- **Toolchain:** Go-Release-Floor einheitlich auf **`go1.27.5`** angehoben.

### Verifizierte Artefakte (`6.4.5`, Commit `5197f7d`)
- `VGT_GeDefense_V6_6.4.5_OneClick.run` — `SHA256: cb9903015943249fd7c88157238f688879f145b7d4a067e104f83adc2ae56315`
- `VGT_GeDefense_V6_6.4.5_Source.zip` — `SHA256: f041faee1357bb7fd5bec2eb18a2024a389f4b0767747b3994dca98d657a5dc5`
- Release-Key-Pin (Slot 0): `a9f1c59cab4bd6520b0435ac686bc26a28ad6373666f64f1b7abca1d6446986f`

### Live-Verifikation & Ehrlich `NOT_TESTED`
- **Live-Server (`2026-12-20`, VGT-Produktivserver):** Upgrade `6.4.4` → `6.4.5`, 6/6 Pflichtchecks PASS (`phase=enforce`, `kernel_policy_state=verified-enforce`, `titan-exec:untrusted`, `attached=0x47f verify_errors=0`, `xdr startup baseline check: checked=5 mismatched=0 tampered=0`, `xdr-baseline.json` 3/3 SHA-256-Match, `gedefense-updater 6.4.5`, `525` aktive Blöcke erhalten).
- **Anti-Spyware-Benchmarks (`6.4.4`, Baseline für `6.4.5`, `n=2`, `S16`–`S21`):** Beide seed-variierten Läufe (`2026-12-18`) erreichen **`9/9` Attack `DETECTED` & `PREVENTED` (`100.0%` TPR)**; `AS-BENIGN-01`: Run 1 `TITAN.EXEC_DENIED` (`rc=126`, 1 FP), Run 2 **`rc=0` (`0.0%` FP)**. Details: [`docs/ANTISPYWARE.md`](../ANTISPYWARE.md).
- **Noch `NOT_TESTED`:** Neuer vollständiger 7-System-HardRed-`1.3`-Lauf (WAF/NetIDS/Malware/Lynis/GoTestWAF stammen aus `6.4.3`), eigener `6.4.5`-VM-Re-Run für `S16`–`S21`, Live-Web-UI-Upload eines `>= 6.4.5`-A/B-Bundles sowie Live-`enforce`-`403`-Probe für `BUG-02` auf der Labor-VM (Unit-/Race-Test PASS).
- **Follow-up `6.4.6`:** Wartungserkennung für nächtliche `unattended-upgrades`/`dpkg`-Läufe unter `ransom_sensor` (ein unter `6.4.4` per `SIGSTOP` pausierter `dpkg`-Lauf wurde im Wartungsfenster per `SIGCONT` sauber beendet) sowie CLI-Wartungsfenster für gepinntes `titan_exec`.

Vollständiges Detail-Changelog: [`CHANGELOG.md`](../../CHANGELOG.md).

## 6.4.1 — 2026-12-06 — GeDefense Compliance Readiness (NIS2 / BSIG / ISO 27001 / BSI) & Botnet-/Protokollierungs-Hotfix

**`6.4.1` ist das EU/DE-Compliance-Readiness-Release und zugleich der aus der Live-Analyse vom 2026-12-06 vorgezogene P0-Hotfix** gegen synchrone Krypto-/Disk-Überlast durch Botnet-/Scan-Traffic. Es baut auf `6.4.0` (Post-Quantum-Kryptografie + nativer A/B-Offline-Updater) auf; Track A (`6.3.2`) und `6.4.0` bleiben vollständig enthalten.

**Scope-Abgrenzung:** GeDefense behauptet keine Zertifizierung per Software. Das Release liefert *Live Technical Control Mapping & Cryptographic Audit Evidence*: technische Kontrollen werden live zugeordnet, Lücken ehrlich ausgewiesen, organisatorische Pflichten (ISMS-Zertifizierung, § 38 BSIG, Offsite-Backup, MFA/SSO, physische/vertragliche Maßnahmen) bleiben als `ORG_REQUIRED` beim Betreiber.

### Highlights
- **Compliance-Mapping (NIS2/§ 30 BSIG, ISO/IEC 27001:2022 Annex A, BSI IT-Grundschutz):** 10 NIS2-Mindestmaßnahmen, technische ISO-Annex-A-Kontrollen und kompaktes Grundschutz-Mapping mit Live-Status `verified|degraded|partial|org_required|unavailable`, Begründung und Deep-Link in die jeweilige UI-View.
- **§ 32 BSIG / Art. 23 NIS2 Meldehelfer:** 24-h-/72-h-/30-d-Fristen-Watchdog aus Incidents/Cases, signierte Melde**vorlage** (kein Auto-Versand), Human-Review-Markierungen, JSON-Export; Dossier-/Melde-Download im Dashboard.
- **Signiertes Prüfer-Dossier:** deterministischer, secret-freier Export (Matrix, Evidence-/Witness-/FIM-/Boot-/Update-Aggregate, SBOM-/Release-Manifest-Hashes, Abgrenzungstabelle) mit Ed25519-Signatur über Payload-SHA-256 und `compliance.exported` im Evidence-Ledger; Auditor-Token (`RoleObserver`) genügt zum Lesen, Meldeentwurf verlangt `RoleOperator`.
- **P0-Botnet-/Protokollierungs-Hotfix:** O(1)-`KineticStrikeCache` + konsolidiertes `kinetic.strike_summary`, `persistPolicy()` einmal pro Batch, `EvidenceLedger.AppendBatch()` (ein Write/fsync/Checkpoint), gzip-versiegelte Archive mit Dual-Hash-Manifest, konfigurierbare Retention (`30 d`/`2 GiB`/`24`), PQC-SSH-Allowlist.
- **TTFA/Prevention:** Kernel-Drains 1 s → 100 ms (CrossView 200 ms); selektive `bpf_prog`-/io_uring-Prevention über Trust-Maps, `-EPERM` + Evidence/`sec_crit` im `enforce`-Modus, `observe` strikt non-blocking, Go-Sync verifizierter Loader-/Worker-Inodes, Evidence-first-Containment nur für untrusted Drop-Root-/Shell-Lineage.

### Live-Incident-Hotfix 2026-12-08 — Ransom-Systemd & IPv6-CVE-Mitigation
`XDR.RANSOM_RENAME_STORM` kann systemd-Kerninfrastruktur nicht mehr killen, wenn `/proc/<pid>/exe` ohne `CAP_SYS_PTRACE` unlesbar ist: exakte systemd-Inodes im eBPF-Rename-Tier, verifizierte `/system.slice/<unit>`-Cgroup plus unit-spezifische eUID im Rust-Core und Go-Control; `comm` bleibt kein Schutzinput. Zusätzlich XDP-/TC-Pre-Conntrack-Drop für IPv6-Fragmente und überlange/unsupported Extension-Header-Ketten (CVE-2026-139281) mit `INGRESS_HEALTH`-Zählern. Details: [`docs/V6.4.1-RANSOM-SYSTEMD-IPV6-INCIDENT.md`](../V6.4.1-RANSOM-SYSTEMD-IPV6-INCIDENT.md).

### Audit-Remediation `VGT-AUDIT-20261206-6410`
Die unabhängige Gegenprüfung des 6.4.1-Stands (1 CRITICAL, 11 HIGH, 8 MEDIUM, 3 LOW) ist vollständig abgearbeitet: atomarer Parser-Cell-cgroup-Attach (FIND-001), comm-Spoof-Schutz (FIND-003), io_uring-TGID-Lifecycle (FIND-004), BPF-Guard-Wire-Contract (FIND-005), Gateway-Session-Rotation (FIND-006), lesende Observer-Exports (FIND-007), PQC-Sidecar/Cutover (FIND-008), L7-/Feed-/Titan-/XDR-Härtungen (FIND-009–012), Evidence-Recovery/Gzip/Upload/Updater/RBAC/PID-Reuse/Policy/Supply-Chain (FIND-013–023) und die Ketten CHAIN-001…005. Details: [`docs/V6.4.1-AUDIT-REMEDIATION.md`](../V6.4.1-AUDIT-REMEDIATION.md). Lokaler Gate-Lauf `AUDIT_GATE_EXIT=0`; Live-Kernel-BPF/LSM und Live-A/B-Cutover bleiben als NOT_TESTED dokumentiert.

### Artefakte
- `VGT_GeDefense_V6_6.4.1_AB-Update.tar.gz` (signiert mit dem **offline** Release-Key), `gedefense-control`/`gedefense-core`/`gedefense-updater`/`gedefense-access` 6.4.1, `dist/` 7 Artefakte @ 6.4.1.
- Nach dem A/B-Finalize muss `gedefense-control` kontrolliert neu gestartet werden, damit der neue 6.4.1-Code und die Compliance-UI den aktiven Slot übernehmen.

### Ehrlich NOT_TESTED
- Echter Kernel-/LSM-/CAP_BPF-Lauf der neuen Prevention und HardRed-1.3-Re-Run (`AS-S16`/`AS-S17`/`AS-S19`, TTFA < 250 ms) auf Zielhost/VM.
- Live-A/B-Update `6.4.0 → 6.4.1` auf `prod-node.example.com` inkl. Health-Gate/Rollback/Restart und Live-Verifikation (`FIM=VERIFIED`, `AP-0=active`, `protection=enforce`, `blockers: []`).
- Echter Botnet-Burst auf Produktionshardware (Unit-/Burst-Tests belegen O(1)-Deckel und Batch-Commits).

Details: [`docs/V6.4.1-RELEASE.md`](../V6.4.1-RELEASE.md) · Plan: [`docs/V6.4.1-PLAN.md`](../V6.4.1-PLAN.md)

## 6.4.0 — 2026-12-03 — GeDefense Vasili Edition (Community Edition / CE) *(Current release)*

**`6.4.0` ist das Krypto- und Update-Release (Track B des Masterplans) auf Basis von `6.3.2`.** Es migriert die GeDefense-Vertrauenskette auf Post-Quantum-Signaturen (`ML-DSA-87` FIPS 204, `SLH-DSA-SHAKE-256s` FIPS 205, hybride Dual-Signatur für Root-/Offline-Artefakte) und MACs (`KMAC256`/`HMAC-SHA-512`, Core-IPC `VGT4`), und liefert den nativen, serverlosen A/B-Offline-Updater mit signierten Bundles, Preflight, Health-Gate, Auto-Rollback und Kernel-Schutz-Kontinuität. Track A (`6.3.2`: Ransom-Wartungsschutz, AIDE-Canary-Exclusion, RAM-/Event-Flut-Hygiene, Operations-Hygiene) ist enthalten und bleibt wirksam.

### Highlights
- **Post-Quanten-Kryptografie:** Natives `ML-DSA-87` aus der Go-1.27-Stdlib für Laufzeitsignaturen; reine Go-Stdlib-Implementierung von **SLH-DSA-SHAKE-256s (FIPS 205)** gegen **NIST-ACVP-KAT-Vektoren** byte-exakt verifiziert; **KMAC256 (SP 800-185)** über `crypto/sha3`; **hybrider Dual-Signatur-Envelope** (beide Signaturen Pflicht) für Release-/TUF-/GeoIP-Artefakte **und A/B-Update-Bundles** mit gepinnter Key-Registry und Rotation/Overlap. Der Updater ist produktiv hybrid-verdrahtet: mit `GEDEFENSE_PQC_ROOT_KEYS` erzwingen Worker und Control-Preverify Hybrid-Bundles; ohne Registry gilt Legacy nur im offenen Dual-Verify-Fenster, ein geschlossenes Fenster ist fail-closed. Keine externen Go-Module.
- **Laufzeit-Migration mit Dual-Verify:** Policy-Snapshots, Evidence-Ledger, Forensics und PermitV1 auf ML-DSA-87 V2; V1-Ed25519 nur noch im expliziten Migrationsfenster (`GEDEFENSE_PQC_LEGACY_VERIFY`, Default an), V2 nie per Ed25519 akzeptierbar; kein History-Rewrite, Ketten-/Rotation-/Fail-closed-Semantik unverändert. Witness-/Boot-Sites bleiben dokumentiert Ed25519 (V2-Roadmap).
- **Core-IPC `VGT4`:** HMAC-SHA-512 mit Domänen-Trennung `VGT-GEDEFENSE-IPC-V2`, strikte Tag-/Längen-Parser, kein SHA-256-Fallback, klare Mismatch-Fehler; Cross-Language-Testvektoren Go↔Rust byte-identisch.
- **MAC-/KDF-Härtung:** Storage-KDF auf KMAC256 (v2-Envelope, v1 dual-read), Behavior-MAC auf HMAC-SHA-512 V2, Deception auf KMAC256-Master-Key/V2-Domänen; weitere MAC-Pfade versioniert bzw. begründet zurückgestellt (`docs/MAC-AND-KDF-MIGRATION.md`).
- **Nativer A/B-Offline-Updater:** signiertes Offline-Bundle (Frontend-Upload nur nach RBAC + Argon2id-Step-Up; Streaming-/Format-/Bomben-Limits), Control-Plane-Vorverifikation ohne Schreibzugriff auf `/opt`, dedizierter root-`gedefense-updater` (systemd oneshot/path) mit Zero-Trust-Zweitprüfung, Preflight (ELF/ABI/`--preflight`/eBPF-Probe), atomarem Slot-Swap, 45–60-s-Health-Gate und automatischem Rollback; Update-Window/FIM-Rebaseline/XDR-Selfguard-Koordination; XDP-/LSM-/cgroup-Link-Pin-Handoff für Kernel-Schutz-Kontinuität über den Core-Neustart.
- **Artifacts:** `VGT_GeDefense_V6_6.4.0_*`, `GeDefense-6.4.0-*`.

### Audit-Remediation (unabhängige Gegenprüfung, 2026-12-03)
- **Updater-Version/dist (FIND-NEW-01/CHAIN-002):** `gedefense-updater` wird über die zentrale `VERSION` gebaut (`-ldflags -X main.version`), meldet `6.4.0`; `dist/` wurde vollständig auf 6.4.0/VGT4 neu gebaut (kein VGT3/VGT4-Mix mehr). Neues fail-closed `scripts/verify-dist-consistency.sh` sichert Artefakt-Versionen, ELF-Format, statischen musl-Core, VGT4-Domain und Freshness ab und ist Pflichtschritt in Release-Tests/Packaging.
- **Signierter Release-Vertrag (FIND-NEW-03):** `gedefense-updater` ist jetzt in `RELEASE_STAGE`, SBOM, Provenance, signiertem Manifest (6 Binär-Artefakte + 2 Pflicht-Metadaten), Assets und Publish-/Verify-Listen — kein un-signiertes Payload-Binary mehr.
- **Toolchain-Gate & SCA (FIND-NEW-04):** `verify-release-toolchains.sh` erkennt die gepinnte Toolchain modulbewusst (Go 1.27.4), `--require-security-floor` Exit 0; `scripts/security-sca.sh` führt `govulncheck` real aus (keine erreichbaren Schwachstellen für `control`/`gateway`), `cargo-audit` ist in dieser Umgebung ehrlich `BLOCKED` (CI-Voraussetzung).
- **Mail-/Panel-Dienste & Wartungskette (FIND-NEW-02/05, Track A):** Dovecot/`mail_crypt` als FULL-Inode-Ausnahme + Mail-Pool-Isolation; `advanced.allow_processes` wird live in die Kernel-Trust-Map synchronisiert; Shebang-Wartung nur mit vertrauenswürdigem Interpreter-`exe`. Details: `docs/V6.4.0-AUDIT-REMEDIATION.md`.

### Release-Key-Management, Build-Pinning & A/B-Updater-Polish (Runde 3)
- **Deterministische Key-Ableitung statt Key-Sprawl:** `derive-release-key` in `scripts/release-tool.py` **und** `vgt-release-sign` leitet aus einem Offline-Master-Seed/Passphrase pro Index reproduzierbar Ed25519-, ML-DSA-87- und SLH-DSA-SHAKE-256s-Material ab (scrypt + HKDF-SHA-512, Domain `VGT-RELEASE-ROOT-KEY-DERIVE-V1`; Python und Go erzeugen nachweislich denselben Public Key). Private Seeds nur bei explizitem `--out-private` (0600); Doku in `docs/security/RELEASE-KEYS.md`.
- **Compile-time Trust-Pinning & Rotation:** `RELEASE_SIGNING_PUBLIC_KEY`/`RELEASE_SIGNING_OVERLAP_PUBLIC_KEY` werden beim Build zu 64-hex normalisiert und per `-ldflags` synchron in `gedefense-control` und `gedefense-updater` gepinnt (active + optional Overlap; ungültig ⇒ Build fail-closed). `--release-key-fingerprint` zeigt nur Fingerprints; read-only `--verify-bundle` prüft ein Bundle mit exakt dem gepinnten Trust (valid PASS, fremder Seed REJECT); `verify-dist-consistency.sh` erzwingt Pin-Parität. Ein vom Bundle/Env/API übergebener Ed25519-Key wird weiterhin **niemals** akzeptiert.
- **Live-Fixes vom Zielhost:** OneClick startet und verifiziert `gedefense-updater.path` (statt nur `enable`); Slots-Status nach Installation repariert — Ursache war ein archiviertes `.preupgrade`-Verzeichnis als `previous`-Ziel, das `updater.Current()` fail-closed verwarf; Installer-Guard setzt `previous` nur auf echte Versions-Slots, schreibt zusätzlich `<release>/VERSION`, `readOnlySlotVersionsAt()` nutzt den Default-Root; `Current()`-Härtung unverändert. Doku: `docs/UPDATER-UPLOAD.md` §6.
- **Ehrlich NOT_TESTED:** HSM/TPM-Bindung des Master-Seeds und die physische Offline-Zeremonie; Live-Lauf der Path-Unit/Slot-Reparatur auf echtem Zielhost (in CI über exaktes Datei-Layout + statische Template-Gates geprüft). Details: `docs/V6.4.0-VERIFICATION.md` §9.

### AP-0 bpffs-Pinning, Link-Pin-Handoff & Pin-Selfhealing (Runde 4)
- **Live-Bug behoben:** Linux-bpffs verbietet Punkte in Pin-Dateinamen (`EPERM`) — die alten Temp-Namen (`.NAME.tmp`, `...tmp.<pid>`) ließen ab dem 2. Core-Start alle 23 Map-Pins und alle Link-Pins scheitern (`map_pin_adopt_fail=23`, `link_pin_fail=4`, Dashboard `bpffs=false·pins=false`). Jetzt punktfrei (`NAME__tmp`, `...__tmp_<pid>`) inkl. injektivem Scope-Encoder für Interfaces/Hooks (z. B. `eth0.10`); Legacy-Altlasten werden nur regulär/non-symlink bereinigt, PING-Format bleibt kompatibel.
- **Pin-Selfhealing:** unabhängige retained Map-Handles für **alle** `CRITICAL_MAPS` (FD-Dup, kein unsafe), rate-limitiert (30 s), Evidence-first (`KIND_BPFFS_UNAVAILABLE`/`KIND_PIN_MISSING` → `KIND_PIN_RESTORED`), Boot-Mount-Race heilbar. **Ersetzte/manipulierte Pins (`Replaced`) werden nie automatisch überschrieben** — Tamper-Evidence bleibt.
- **Ehrliche Dashboard-Rückkehr:** `+map-pins:`-PING-Token wird bei jedem PING dynamisch aus dem aktuellen Zustand gebaut; `SELF_GUARD_STATUS` `missing`/`replaced` sind aktuelle Zählungen (nicht kumulativ), historische SELF_TAMPER-Events bleiben erhalten ⇒ nach erfolgreicher Heilung wieder `active`.
- **FD-Limit:** `gedefense-core.service` `LimitNOFILE=65536` (gegen `Too many open files` im on-write-Sensor), statisch in Install-Smoke/Template-Gate/Audit gepinnt.
- **Verifikation:** unabhängiges Review-Dossier `docs/V6.4.0-PINNING-HEALING-REVIEW.md` + **echter bpffs-Kernel-Nachweis** (C-Probe): Punkt-Pin → `EPERM`, punktfreier Temp-Pin + `rename`-Overwrite → OK. Live-Zielhost-Restart bleibt ehrlich `NOT_TESTED`.

### Migration & Betrieb (wichtig)
- **Kein gemischter Betrieb:** `VGT4`-Core und `-Control` gemeinsam aktualisieren; V2-Artefakte sind für ältere Binaries strikt unlesbar. Vor dem Upgrade Backups von Stores, Storage-Key und `.mldsa87`-Anchors anlegen.
- **Rollback:** nur mit Backup der V1/V2-Stores; Details in `docs/operations/MIGRATION-NOTES.md` und `docs/security/CRYPTOGRAPHY.md`.
- **Dual-Verify-Fenster:** erst nach vollständigem Rollout schließen (`GEDEFENSE_PQC_LEGACY_VERIFY=0` / `GEDEFENSE_MAC_LEGACY_VERIFY=0`), sonst werden nicht migrierte V1-Artefakte fail-closed abgelehnt.
- **Updater:** Offline-Bundle bauen mit `scripts/build-offline-update-bundle.sh` bzw. `vgt-release-sign`; Upload/Apply/Health/Rollback-Ablauf in `docs/UPDATER.md`, `docs/UPDATER-UPLOAD.md`, `docs/UPDATER-WINDOW.md`, `docs/LINK-PIN-HANDOFF.md`.

### Verifikation (Auszug; Details in `docs/V6.4.0-VERIFICATION.md`)
- Vollständige Go-/Rust-Test-Suites, NIST-ACVP-SLH-DSA-KAT, KMAC-SP-800-185-Vektoren, Cross-Language-VGT4-Vektoren, PQC-Dual-Verify-/Downgrade-Reject-/Hybrid-Envelope-Tests, Updater-Kern-/Worker-/Upload-Tests + Race, Gateway-Suite, Security-Audit, Installer-/Paket-Smoke, unabhängige Sicherheits-Gegenprüfung (`docs/V6.4.0-SECURITY-REVIEW.md`; FIND-001 vor Release behoben) und `SECURITY AUDIT PASS` mit eng geprüfter Worker-Exec-Allowlist (`docs/SECURITY-AUDIT-EXEC-ALLOWLIST.md`).
- **NOT_TESTED (Real-Host):** Live-Upgrade/Rollback-Rehearsal, echtes eBPF-Link-Pin-Handoff (kein CAP_BPF in CI), 1-GiB-Upload, systemd-Boot/AIDE/apt-Ketten, TPM-Live-Attestierung, PQC-Key-Rotation über Full-Rollout. Operator-/Zielhost-Abnahme.

## 6.3.2 — 2026-12-03 — GeDefense Vasili Edition (Community Edition / CE)

**`6.3.2` ist ein Stabilitäts-, False-Positive- und RAM-Hygiene-Release auf Basis der Live-Analyse von `6.3.0`/`6.3.1`.** Es behebt die drei produktionskritischen Befunde: abgebrochene Systemwartung durch `XDR.RANSOM_RENAME_STORM`, die AIDE-/Nemesis-Canary-Blockade bei `dailyaidecheck.service` und das Speicherwachstum von `gedefense-control` (4,0 GiB RSS / 6,3 GiB Peak) durch Event-Flut und fehlende Map-/Heap-Hygiene. Zusätzlich werden `startup_reconcile`, StyX-Zellstatus und `core_mode` ehrlich projiziert.

### Highlights
- **Systemwartung wird nicht mehr abgebrochen (`AP 1`):** Standard-Wartungsprogramme (`apt`/`dpkg`/`unattended-upgrade`/`mandb`/`logrotate`/`ldconfig`/`update-initramfs`/…) sind nur noch vom `RENAME_STORM`-Heuristik ausgenommen; die Verschlüsselungs-/Entropie-Erkennung bleibt für sie **aktiv**. Postinst-Subprozesse (`sh`, `rm`, `mv`) werden über eine verifizierte Root-Wartungs-Vorfahrenkette (EUID 0, `/usr|-/bin|-/sbin|-/lib*`-Executable, Shebang-Skriptpfade, systemd-Wartungseinheiten) erkannt und nicht eingefroren. Das Go-Eskalations-Gate prüft `advanced.allow_processes` + Wartungskette und gibt den Freeze mit `XDR_GROUP_CONT` frei, statt `SIGKILL` zu eskalieren.
- **AIDE vs. Nemesis-Canaries (`AP 2`):** Managed AIDE-Exclusion (`!/var/lib/vgt/gedefense/canaries`) in Installer, Paket-Post-Install, Upgrade und Uninstall; idempotent, atomar, Symlink-/TOCTOU-gehärtet, ausschließlich auf das Canary-Verzeichnis begrenzt. `CANARY_SUSPICIOUS_SYSTEM_ACCESS` bleibt unverändert scharf.
- **RAM-Hygiene & Event-Flut (`AP 3`):** `sbcNormalizeExecutable()` verwirft `"unknown"`/`"kernel"`/nicht existierende Pfade → kein globaler `exe:sha256("unknown")`-Bucket; Cross-View-Dedupe ohne `TsNS` mit 15–20-min-Cooldowns und sauberer `LIB_DELETED`-/`LIB_FOREIGN`-Trennung; `*Seen`-Map-Compaction; `GOMEMLIMIT` 512 MiB (256 MiB–4 GiB clamp) + `MemoryHigh/MemoryMax` in der systemd-Unit; `FreeOSMemory()` nach Ledger-Verify/-Rotation und Case-Repair.
- **Ehrliche Operations-Zustände (`AP 4`):** `startup_reconcile` erst nach Core-IPC-`PING` und persistentem Profile-Abgleich (Transportausfall = deferred, nicht `recovery_required`); gestoppte StyX-`per_cell`-Units werden pro Zelle `inactive` statt global `degraded`; `core_mode` bildet den tatsächlich gepollten `titan-exec`-Modus ab.
- **Mail-/Panel-Dienste & Live-Allow-Sync (`AP 1.2`):** Dovecot mit `mail_crypt` wird nicht mehr durch `RENAME_STORM`/`ENTROPY_BURST` beendet: `/usr/sbin/dovecot` und `/usr/lib/dovecot/{imap,lmtp,pop3,anvil,config}` sind `(s_dev,i_ino)`-basierte FULL-Ausnahmen im Exec-Inode-Gate; spezifische Tasknamen dienen nur als Fallback; verifizierte Dovecot-Worker werden als Pool-Worker isoliert (Master-Baum bleibt geschützt). `advanced.allow_processes` wird strikt validiert live in die Kernel-Trust-Map synchronisiert (`EXEC_INODE_ALLOW_ADD/DEL`, Ransom-FULL, kein Credential-Read) — Startup und nach jedem Settings-Apply, mit Statuszählern/Retry; siehe `docs/operations/OPERATIONS.md`.
- **Shebang-Wartungshärtung (`FIND-NEW-05`):** `script_verified` gilt nur noch, wenn der reale Interpreter (`/proc/<pid>/exe`) nicht-leer, absolut, nicht `(deleted)` und unter `/usr|/bin|/sbin|/lib*` liegt (Rust + Go, Negativtests).
- **Artifacts:** `VGT_GeDefense_V6_6.3.2_*`, `GeDefense-6.3.2-*`.

### Kompatibilität & Betrieb
- Kein Datenformat-Bruch: Evidence-Ledger, Transaktionen, Permits, Witness und StyX-Schemas bleiben abwärtskompatibel; neue Statusfelder sind additiv (`reconcile_deferred`, `paths_inactive`, `library_class`).
- Bereits durch den alten `startup_reconcile`-Fehler entstandene `recovery_required`-Records werden **nicht** automatisch aufgehoben; sie bleiben fail-closed und müssen vom Operator geprüft und per `POST /api/v1/transactions/{id}/reverse` bestätigt zurückgesetzt werden. Der Fix verhindert nur neue Fehlklassifizierungen.
- XDR-Ausnahmen (`advanced.allow_processes`) werden ausschließlich über `PUT /api/v1/settings/xdr` gepflegt (siehe `docs/operations/OPERATIONS.md`), nicht per Live-Edit an `/etc/vgt/gedefense/gedefense.toml`.
- Track B des Masterplans (`AP 5` PQC-Migration `ML-DSA-87`/`SLH-DSA`, `AP 6` nativer serverloser A/B-Offline-Updater) ist **nicht** in `6.3.2` enthalten und wird als eigene Feature-Version geführt.

### Verifikation (Auszug, Details in `docs/V6.3.2-VERIFICATION.md`)
- Rust-Core: `cargo test -p gedefense-core` — 272 passed / 0 failed / 5 ignored (reale Kernel-Smokes).
- Go-Control: vollständige Paket-Suite + gezielte AP-Tests, `go vet`; Gateway-Suite; JS-Syntax; `scripts/security-audit.sh`.
- Installer/Paketierung: `packaging/tests/aide-canary-exclusion-test.sh` (41 passed), `packaging/tests/install-smoke.sh` (81 passed / 0 failed; reale `pacman -U`-/systemd-Boottests `NOT_TESTED`), `scripts/tests/run_release_tests.sh`.
- **Nicht auf dem Zielhost verifiziert:** Live-Rollout auf dem produktiven Zielhost der Live-Analyse, echter `dailyaidecheck`-Lauf mit AIDE, Memory-Soak und `apt-daily-upgrade`-/`logrotate`-/`man-db`-Echtlauf — diese Gates bleiben Operator-Abnahme.

## 6.3.1 — 2026-11-29 — GeDefense Vasili Edition (Community Edition / CE)

**`6.3.1` is a reliability, rolling-distro (Arch/Fedora/openSUSE), and Linux-7.3 compatibility release on top of `6.3.0`.** It keeps the *GeDefense Vasili Edition* branding while formally designating the open-source distribution as **CE — Community Edition** (`AGPL-3.0-only`, free for home use, private PCs/servers, and open-source deployments), alongside custom **Business** and **Mil** editions on request.

### Key Fixes & Improvements
- **Arch / Rolling-Distro & Qt6 ABI Safety:** Replaced `pacman -Sy` in all installers with read-only `pacman -Q` checks + fail-closed `--allow-system-upgrade` (`pacman -Syu`), added `scripts/rollback-gedefense.sh` with `--check-abi` (`qt6-*` minor-version alignment & `ldd` check), and enforced a static audit ban on partial-upgrade `pacman -Sy` calls.
- **Host Auth & Universal Build Exemptions (`AP-1` / Ransomware):** Added `/usr/bin/*` usrmerge paths + Polkit/SDDM/KScreenLocker/GDM/sshd PAM helpers to `AUTH_EXEC_PATHS`, added `unix_chkpwd`/Polkit pre-flight verification before arming `exec_inode` gate, expanded `SYSTEM_RANSOM_PATHS` & `TRUSTED_COMMS` (`pacman`, `dnf`, `rpm`, `zypper`, `go`/`compile`/`link`/`cgo`/`asm`, `gcc`/`g++`/`clang`/`cmake`/`ninja`/`tar`/`zstd`), and ensured the kernel ransomware sensor stays disarmed in `observe` mode.
- **Linux 7.3 BPF Verifier, `systemd 262`, Qt6 & Flaky-Test Fixes:** Switched persistence LSM hooks to compile-time constant `ctx.arg` slots after ABI checks, added `stop_gedefense_units()` for `systemd 262`, added `+styx-rx` to installer/validator `core_mode` checks, fixed `python3 -c` stdin pipe parsing in upgrade hooks, replaced `Qt::UTC` with `QTimeZone::utc()`, fixed UTF-8 mojibake in `generate_tls()`, added musl target detection in `build_rust_stack()`, and fixed `on_write_tests.rs` FD reuse (`F_DUPFD_CLOEXEC, 512`).
- **Artifacts:** `VGT_GeDefense_V6_6.3.1_*`, `GeDefense-6.3.1-*`.

## 6.3.0 — 2026-11-26 — GeDefense Vasili Edition (Anti-Spyware `AP-0`–`AP-9`, Kernel Resilience, Refactoring & HardRed 1.3 Validation)

**6.3.0 is the current Anti-Spyware, eBPF Rootkit-Defense, and Architectural Refactoring release.** Building on `6.2.1`, it introduces the ten coordinated Anti-Spyware & Kernel-Resilience planes (`AP-0`–`AP-9`), executes the 5-wave clean structural modularization across Go control/gateway, WebUI, Rust core/eBPF, and 10-stage security audits, and adds post-release stability fixes (`cross_view` 15-char `BPF_OBJ_NAME_LEN` matching, `persistenceBenignRootProcRead` non-attach procfs status triage, multi-CPU `sec_crit` SMP skew tolerance, dynamic local-host `StyX` mask exclusion, and pooled PHP-FPM panel worker isolation). Full specification: [`docs/ANTISPYWARE.md`](../ANTISPYWARE.md) · Benchmark dossier: [`benchmarks/vgt-hardred-6.3.0/`](../../benchmarks/vgt-hardred-6.4.3).

> **VGT Benchmark Validation (`6.3.0`):** Measured with the VGT-owned, reproducible **[VGT HardRed](https://github.com/visiongaiatechnology/redhard)** harness (not an external third-party certification): **HardRed 1.2 Standard Security Benchmark** **`94.95 / 100 · PASS`** (`96.73` Efficacy · `100.0` FP-Resilience vs. `6.2.1` `94.73`), **ARES 1.2** Design **`86.90`** / Runtime **`96.68`** / Adaptive **`93.46`** / Self-Protection **`90.00`**, and **HardRed 1.3 + Anti-Spyware (`S16`–`S20`)** **`90.09 / 100 · PASS`** (`100.0%` Det TPR / `75.0%` Prev TPR / `0.0%` Protection-FPR across all domains; ARES 1.3 `86.90 / 96.52 / 87.70`, `54/54` chains interrupted).

### Highlights
- **Sensor self-protection & kernel defense:** static musl core (`static-pie`, no `NEEDED`) with BPF pin/ring-drop/canary self-tamper reporting; executable-inode trust (`TRUSTED_EXEC_INODES`, BTF `mm->exe_file->f_inode`) instead of spoofable `comm`; attach-time eBPF guard (`security_bpf_prog` + helper-risk bitmap) for `bpf_probe_write_user`/`bpf_override_return`/`bpf_send_signal`; 8-domain cross-view (BPF ID-gap, `NETLINK_SOCK_DIAG` with `PACKET_SHOW_FILTER`, task/getdents `/proc` consensus, LKM/ftrace, library/pin) against LinkPro/VoidLink/BPFDoor/GhostMap/PUMAKIT-class rootkits.
- **io_uring, LKM and persistence coverage:** BTF-optional `uring_override_creds`/`uring_sqpoll`/`uring_cmd` LSM hooks + io_uring tracepoints; pre-stealth module load capture; `ld.so.preload`/linker/PAM/sshd library-integrity, systemd generator/udev/drop-in integrity and camera/microphone/evdev/memory-scraping sensors. Opt-in `kernel.io_uring_disabled` (never default 2) and `vm.memfd_noexec=2`, custom mask `0x00df_ffff`.
- **StyX phase 2, DNS tunnelling, GIEF/SBC:** real ingress RX observation and bidirectional PCR (`XDR.STYX_PCR_EXFIL` only PCR > 0.60 + ≥ 256 KiB + live ingress evidence); bounded UDP/53 capture with five-signal DNS-tunnelling analysis (`XDR.DNS_TUNNEL` only at ≥ 3 simultaneous signals); `gief/v1.0` envelope (capability, correlation quality, `SBC-PROV-01`…`SBC-EVID-08`, evidence hashes, blindspots) and a bounded time-weighted SBC entity graph.
- **False-positive discipline & evidence governance:** PermitV1 broker (AUTHORIZED/TOLERATED/ANALYST_MODE, encrypted store, fail-closed, never AUTHORIZED unsigned, suppression-only, 0 auto-kills in the dev-build simulation); persistent encrypted review queue (256 MiB reserve); evidence-first `QUARANTINE_PRUNE`; mandatory explainability on every finding; built-in TOLERATED profiles for dev/container/security tools and web pools.
- **ARES self-defense:** `S09` TUF-grade `2-of-3` Ed25519 threshold signatures with role separation, short expiry and monotonic anti-rollback epoch plus a signature-independent semantic guard (≤ 20 % deletion budget, untouchable system paths, no wildcard global allowlists); `S12` independent `SEC_CRIT_EVENTS` high-priority ring + per-`(class,cgroup,uid)` token buckets (`XDR.TELEMETRY_FLOOD_SUPPRESSION`, `capability.degraded`, no silent fail-open); `R6` server-enforced Observer/Operator/Critical-Unlock with bounded step-up and brute-force lockout; `S08`/`S15` witness priority push **before** the local forensic log append.
- **Chameleon (opt-in):** bounded signed install manifest, neutral sockets/paths/ports and same-length neutral rename of kernel-visible eBPF program/map identifiers at load time; default-off byte-identical behaviour, invalid manifests are fatal, admin keeps the signed mapping audit.
- **Artifacts:** `VGT_GeDefense_V6_6.3.0_*`, `GeDefense-6.3.0-*`.

### Verification summary
- Rust: common **97** / core **259 passed, 0 failed** (5 ignored real-system smokes); static musl core built.
- Go: control tests pass (292 s) and `-race` pass (427 s); gateway pass (28 s); `make fuzz-smoke` **24/24 PASS**.
- eBPF release object **471,400 B**; `security-audit.sh` PASS with V6.3.0 anchor blocks and ELF checks; all validators PASS.
- Real-kernel smokes (WSL2 6.18 root): AP-6 ingress 9 live FlowEvents, DNS 2 real capture records, S12 **0 % critical-record loss** under an 8×400 exec flood (2 678 bulk records throttled); Chameleon real-object 174 renamed symbols / 44 programs / 132 maps parsed.
- NOT_TESTED, no claim made: live BPF-LSM attach/deny on a real host, production systemd E2E, Chameleon on a live host/`bpftool`, browser→gateway TLS step-up, external witness acknowledgement, real TUF publisher/R5 parser path, live S12 quota enforcement, live daemon `SEC_CRIT_*` transport.

## 6.2.1 — 2026-11-23 — Kernel Behavioral XDR, Inode Quarantine Lock & Service-Pool Isolation

**6.2.1 strengthens kernel behavioral telemetry, malware quarantine confinement, and multi-worker service-pool resilience on top of 6.2.0.** It increases the VGT HardRed overall score from `86.16` to **`93.31 / 100 (PASS)`**, achieves **`100.0%` prevention TPR** in `hardred-malware` (`95.6` vs. `65.6`) and **`93.3%` detection / `100.0%` prevention TPR** in `hardred-endpoint` (`94.2` vs. `59.0`, `8.6%` damage ratio), and outperforms the OSS Best-of-Breed stack (`55.40 / FAIL`). Full details: `docs/V6.2.1-RELEASE.md` · Raw results: `benchmarks/vgt-hardred-6.2.1/`.

### Highlights
- **Kernel malware inode lock & quarantine boundary (`FIND-G-001`):** `MALWARE_DENIED_INODES` locks confirmed malicious files directly inside the `file_open` BPF-LSM hook (`-EACCES`) even in non-root `0755` drop directories without broad DAC override capabilities, while `CORE_QUARANTINE_ALLOWED_ROOTS` / `FORBIDDEN_ROOTS` and `capture_open_fd_only()` confine Vault reads strictly inside safe drop roots.
- **Kernel behavioral XDR & subshell `argv` capture:** `EXEC_ARGV_EVENTS` (`512` B), `KERNEL_PROBE_EVENTS` (`64` B), `getname_flags` `kretprobe` demand-page resolution, and multi-CPU `aya` tracepoint activation deliver `XDR.PTRACE_ATTEMPT`, `XDR.KERNEL_PROTOCOL_PROBE`, `XDR.CREDENTIAL_PROBE`, `XDR.SYMLINK_OVER_SENSITIVE`, and discovery rules (`KD.LINUX.DISCOVERY.ACCOUNT`, `KD.LINUX.DISCOVERY.SUID`).
- **Service-pool isolation & beacon/FIM hygiene:** Tightened ransomware thresholds (`15 -> 6` / `25 -> 18`) with `RANSOM_TRUST_POOL_METADATA` and PPID-only `stop_process_descendants`/`collect_tree` worker isolation, filtered loopback/link-local/`pid=0` StyX flows (`isIgnoredNonExternalFlow`), moved `ChronosScanner.Scan` asynchronously off the XDR tick (`chronosRunning`), and polled healthy `StyxFlowHealth` at `1s`.
- **Artifacts:** `VGT_GeDefense_V6_6.2.1_*`, `GeDefense-6.2.1-*`.

## 6.2.0 — 2026-11-21 — Defense Maximization & Telemetry Resilience

**6.2.0 is the HardRed-driven hardening release on top of 6.1.2.** It closes the confirmed malware, endpoint-containment, StyX cold-start drift and flow-telemetry gaps without weakening the strict `0.0 %` protection-FPR gate. Full details: `docs/V6.2.0-RELEASE.md`.

### Highlights
- **Malware:** asynchronous `FAN_CLOSE_WRITE` watcher on `/tmp`, `/var/tmp`, `/dev/shm`, `/var/www`; bounded recursive ZIP/GZIP/TAR inspection; automatic encrypted quarantine; `PrivateTmp=false` with strict per-path grants; raw `POST`/`PUT` malware inspection in the inline WAF.
- **Endpoint:** TITAN Exec global `untrusted` mode 4 (non-root/world-writable drop paths); bounded process-tree/PGID kill with pidfd identity checks; eBPF ransomware sensor with immediate reversible `SIGSTOP`; `file_open` BPF-LSM credential guard for `/etc/shadow`, `/etc/gshadow` and bound secrets.
- **StyX:** symbolic `cgroup_path` identities and dynamic cgroup2 inode re-resolution with drift/degraded reporting; `FLOW_EVENTS` 16 MiB / 64-record drain / 16 KiB payload; emitted/drop-ratio, drain-lag and separate telemetry-vs-enforcement status in API/dashboard.
- **WAF:** SQL comment/whitespace canonicalization, secret-config scanner, semicolon chains, bounded 780 KB–1.5 MB fast-pass, deterministic `429` + `Retry-After`, raw-body EICAR/webshell blocking.
- **Hardening/context:** expanded CIS/Lynis sysctl + opt-in provisioning baseline; Kinetic→XDR attack stories. Distributed canaries remain out of scope (the existing privileged canary root is unchanged).
- **Artifacts:** `VGT_GeDefense_V6_6.2.0_*`, `GeDefense-6.2.0-*`.

### Audit follow-up (2026-11-22)
- On-write malware scanning is now UID-independent (www-data/uid-1000 drops are no longer ignored); the non-executable probe covers archives up to 16 MiB.
- `HARDENING_SET` accepts `astraeaos-cis-l1`, 21-bit custom masks and the new CIS keys; the balanced/strict profiles were extended and old 6.1 persisted profiles are still recognized for upgrade. The core systemd unit has exact grants for the new `/proc/sys` controls.
- The ransomware sensor arms at core load when a kprobe attached and drains on the 100 ms control tick instead of a one-second idle gap.
- The credential guard allowlist now includes local TTY login, cron and account/group tooling (`login`, `useradd`, `usermod`, `groupadd`, `gpasswd`, `chage`, `vipw`, `pwck`, `grpck`, …), preventing package maintainer scripts and local logins from receiving `EACCES` on `/etc/shadow`.

### Verification
- WSL Ubuntu-24.04 toolchains: Go 1.27.1, Rust stable 1.97.1, nightly `2026-07-16`, Node 24.13.0.
- Rust: `cargo +1.97.1 test --locked -p gedefense-common -p gedefense-core` → exit 0, common 52 + core 164 passed, 0 failed; eBPF nightly `bpfel-unknown-none` release build → exit 0.
- Go/control + gateway tests, the static security audit and the rebuilt `dist/` binaries (control `6.2.0`, gateway `6.2.0-access`, core `6.2.0`, new eBPF object) are listed in `docs/V6.2.0-RELEASE.md`; kernel verifier/live BPF-LSM attach remains a release-gate item on the target host.

## 6.1.2 — 2026-11-20 — Installer Preconditions & Feed-Signing Hotfix

**6.1.2 is a targeted installer and reliability hotfix on top of 6.1.1.** It closes four fresh-install `systemd` unit preconditions in the OneClick installer and fixes a 1-in-256 binary key-parsing edge case in `control/feed_signing.go`. Full release note: `docs/V6.1.2-HOTFIX.md`.

### Changes
- **Fresh-install `systemd` preconditions (`scripts/oneclick-installer-header.sh`):**
  - Provisions `gedefense-desktop` group in both `systemd-sysusers` and `groupadd --system` fallback.
  - Pre-creates `/run/gedefense-scan` (`0750 root:gedefense`), `/run/gedefense` (`2750 gedefense:gedefense-desktop`), and `/sys/fs/cgroup/vgt-cells` (`0775 gedefense:gedefense` when `/sys/fs/cgroup` exists) in `ensure_user_and_dirs()` before `activate_release()` starts `gedefense-cell-helper`, `gedefense-core`, and `gedefense-control`.
  - Pins `CERT_FILE` to canonical `"${TLS_DIR}/access.crt"` (`/etc/vgt/gedefense/tls/access.crt`, with upgrade migration from `${ACCESS_DIR}/access.crt`) so `gedefense-access.service` `ExecStartPre` passes on fresh installs, handles `--help` before the root check, and writes portable `.sha256` basenames in `build-desktop-oneclick.sh`.
  - Guards `reconcile_post_upgrade_posture()` JSON parsing cleanly during control-plane restart.
- **Ed25519 feed signing key loader (`control/feed_signing.go`):** fixes `feedSigningKeyFileBytes()` so a 32-byte seed or 64-byte key ending in `0x0d` followed by `\n` keeps all key bytes; covered by deterministic `0x0d` unit tests.
- **Version and artifacts:** **6.1.2** across `VERSION`, Control (`6.1.2`), Gateway (`6.1.2-access`), Rust workspace/`Cargo.lock`, AstraeaOS contract/PKGBUILD, Arch `PKGBUILD`, OneClick installers, and README links (`VGT_GeDefense_V6_6.1.2_*`, `GeDefense-6.1.2-*`).

## 6.1.1 — 2026-11-19 — Security & Kernel-Compatibility Hotfix

**6.1.1 is the deployable hotfix for the 6.1 line.** It closes the findings of the 2026-11-18 and 2026-11-19 security audits (including the issues that blocked the 6.1.0 deployment gate), isolates the privileged packet capture from the control plane, and adds Kernel 7.3 BTF compatibility. Deploy 6.1.1 instead of 6.1.0. Full release note: `docs/V6.1.1-HOTFIX.md`.

### Security
- **`VGT-AUDIT-20261118-GD61` (FIND-001…007, CHAIN-001/002):** RDS family check, dual-stack `INET_DIAG`/cBPF ports, honest worker crash source with master-cgroup exclusion, XFF scrub + boot-time edge start, 503/409 LPE partial failures with real ASLR enforcement, and UI contract/mojibake fixes.
- **`VGT-AUDIT-20261118-GD61-R2` (FIND-008/009):** `gedefense-capture-helper.service` now owns the raw `AF_PACKET`/`CN_PROC` capture; `gedefense-control.service` is back to zero capabilities and no `AF_PACKET`. The helper is a separate account/unit with a `0600` `SO_PEERCRED` socket, no `AF_INET`/`AF_INET6`, no config/state access and an isolated runtime directory. Also fixed `renderAdvisoryRows` in `exposure.js`, `X-Real-IP` stripping, Worker Guard `strict_reason`, and the Arch `PKGBUILD` version.
- **`VGT-AUDIT-2026-11-19` quick profile (FIND-001…005):** seccomp x32 ABI block, bounded TLS-sensor ALPN/peer maps, lockdown auto-drop ownership across phases and startup re-arm, complete USB console/hub/power-only classification with interface-uevent parent handling, and `Connection`-nominated header stripping in the gateway.

### Kernel compatibility & Cockpit
- **Kernel 7.3 BTF v1:** the Titan BTF parser accepts `24 <= hdr_len <= data.len()` (32-byte header) instead of requiring exactly 24 bytes; section offsets are overflow-checked and truncated/out-of-image headers remain fail-closed. Regression tests cover the 32-byte fixture and `hdr_len > data.len()`.
- **Cockpit Auto-Cooldown:** correlated worker crash storms and critical/high alerts use a two-stage cooldown (`0–15m` RED → `15–60m` YELLOW → `> 60m` GREEN `calm_mitigated`), preventing lifetime counters from pinning the traffic light on RED after incidents subside.

### Version and artifacts
- **6.1.1** across `VERSION`, Control (`6.1.1`), Gateway (`6.1.1-access`), Rust workspace/`Cargo.lock`, AstraeaOS contract, Arch `PKGBUILD`, OneClick installer headers and README release links. Artifacts: `VGT_GeDefense_V6_6.1.1_*`, `GeDefense-6.1.1-*`.

### Verification
- Linux: control `go test -count=1 -timeout 1800s ./...` and gateway tests pass; Rust `cargo +1.97.1 test --locked -p gedefense-common -p gedefense-core -p gedefense-cell-helper` passes (common 43, core 121, cell-helper 41 + 1 root-gated ignored); release and eBPF builds pass; `security-audit.sh`, `validate-systemd.sh`, `validate-i18n.mjs` and install-smoke pass. See `docs/V6.1.0-VERIFICATION.md`, `docs/V6.1.0-AUDIT-REMEDIATION.md` and `docs/V6.1.0-AUDIT-REMEDIATION-20261119.md`.
- NOT_TESTED on this host: BPF verifier/load on a target kernel, sustained live capture/packet-connector traffic, and the offline SCA gate.

## 6.1.0 — 2026-11-18 — Web Exposure, Worker Guard, TLS Sensor, LPE Guard & Edge Terminator

GeDefense **6.1.0** closes the gap between "a CVE exists" and "this host is actually exposed", and adds the kernel-near worker, TLS and local-privilege-escalation defenses that the 6.0.x line announced but left API-only. All new subsystems are default-safe, configurable from the dashboard, and report the capability they actually obtained.

### Module A — Web exposure & posture
- Finds web daemons via `/proc` and reads `/proc/<pid>/exe` (ELF `.rodata`) without executing anything: nginx/Apache version, `--with-http_v2_module`/`v3_module` flags, static OpenSSL.
- Parses `/etc/nginx`, `/www/server/nginx/conf` and `/www/server/panel/vhost/nginx` for `listen … ssl`, `http2` and `quic`/`http3`; performs one loopback ALPN probe per listener.
- Advisory matches (including CVE-2026-123007, CVE-2026-123633, CVE-2026-121810) require **reachability**, and the view shows the matching workaround next to the finding.

### Module B — Worker integrity guard
- Kernel `signal:signal_deliver` tracepoint (6.1.0 eBPF module) plus a netlink proc-connector fallback; only registered worker comm/uid are watched.
- One crash is an audit event; three crashes in 60 s are a CRITICAL incident and a case (`XDR.WORKER_CRASH_STORM`), optionally correlated with open :443 peers.
- Web worker cgroups are classified into the existing Titan exec/mmap gate with `JIT_ALLOW = 0`; master/control units are never included.

### Module C — TLS/ALPN sensor & h2 control-storm budget
- Passive `AF_PACKET` capture of the TLS ClientHello (≤1536 B) and QUIC initial packets feeds the existing TLS engine for every stack, including static-OpenSSL NGINX.
- TCP rx/tx bytes come from the kernel per-socket counters (`INET_DIAG`), not from an ingress-only XDP ratio.
- The storm predicate requires large volume **and** small average packets **and** an inbound pps asymmetry, so a normal 5 GB upload is not throttled. Reactions are staged: alert, then throttle plan, then TTL ban only on persistence or a correlated worker crash.

### Module D — LPE kill-chain blocker
- Per-worker-cgroup `socket_create` policy denies `AF_PACKET`, `AF_TIPC`, `AF_VSOCK`, `SCTP`, `DCCP`, `RDS`.
- Optional StyX `web-ingress-only` profile plus `kernel.randomize_va_space = 2` and the `sctp`/`dccp`/`rds` module blacklist in the hardening catalog.

### Module E — Memory-safe edge terminator
- Optional Go TLS/h2 ingress in front of NGINX/Apache with explicit RFC-9113 limits, structural WAF and HTTP/1.1 upstream. Default off, loopback-only, certificate required.

### Dashboard & settings
- Ten new views: Web Exposure, Worker Guard, TLS Sensor, LPE Guard, Edge Proxy, StyX, Titan Exec, Parser Cells, Emergency Lockdown, Witness.
- Every module has a settings tab generated from the authoritative server schema; values can be changed, disabled and re-enabled at runtime.
- **Runtime Settings v18** adds the five namespaces; a v17 document upgrades without changing any existing behavior.

### Verification honesty
- Go: full `go test -count=1 -timeout 1800s ./...` and `go vet ./...` pass on Linux (Go 1.27.4); the gateway suite passes; `-race` passes for all five new internal packages.
- Rust: `cargo +1.97.1 test` passes for `gedefense-common`/`gedefense-core`/`gedefense-cell-helper` (core 113 tests), the eBPF object builds for `bpfel-unknown-none` with the pinned nightly, and the release binaries build warning-free.
- Release gates at 6.1.0 baseline: `scripts/security-audit.sh` → PASS, `scripts/validate-systemd.sh` → 0, `packaging/tests/install-smoke.sh` → 71 passed, Go/Python/OpenSSL manifest crosscheck → PASS, i18n → 2055 keys × 4 languages.
- Still NOT_TESTED on this host: BPF verifier/load on a target kernel, sustained live capture/packet-connector traffic, and the offline SCA gate.

## 6.0.1 — 2026-11-16 — GeDefense V6 Hotfix (Server-Safe Auto-Arm & AIDE Calibration)

- **Emergency Lockdown remains opt-in:** `ApplySafeV6DefaultsOnEnforce()` no longer auto-arms Emergency Lockdown (`network_lockdown=true`, `require_sources=1`) when transitioning to `enforce`. **StyX** (`monitor`), **Titan Exec Gate** (`contain`), and **Parser Cells** (`enabled`) remain active automatically on `enforce`, while both **Emergency Lockdown** and **Witness** require explicit operator activation.
- **Canary scanner calibration:** Scheduled integrity/AV scanners running under dedicated service accounts (including Debian/Ubuntu `aide` / `_aide`, `updatedb.*`, `tripwire`, `samhain`, `rkhunter`, `chkrootkit`, `clamscan`, `clamd`, `freshclam`, `osqueryd`) are classified as `CANARY_SUSPICIOUS_SYSTEM_ACCESS` (`HIGH`) rather than `CRITICAL` unauthorized probes.
- **V6 OneClick installer & host verification:** Accepted V6 `core_mode` tokens (`+titan-exec:*`, `+lockdown:*`) during live activation checks, and fixed two `gedefense-core` unit tests (`lockdown_hardening::tests::untyped_values_are_never_claimed`, `quarantine::tests::copy_quarantine_aborts_when_the_source_cannot_be_removed`) for `root` / `pam_tmpdir` installer environments.
- **Release packaging hygiene:** `VGT_GeDefense_V6_6.0.1_OneClick.run.sha256` records only the relative archive basename.

## 6.0.0 — 2026-11-15 — GeDefense V6 (5-Point Anti-Spyware Architecture)

**GeDefense V6 (`6.0.0`)** promotes the 5-point anti-spyware blueprint into the V6 release line (Settings v17). In `observe` and `canary` phases all five planes remain **off** so baseline qualification preserves 5.2.0 behavior; once GeDefense is armed (**`enforce`**), `gedefense-control` automatically activates the safe V6 baseline (**StyX** `monitor`, **Titan Exec Gate** `contain`, **Parser Cells** `enabled`, **Emergency Lockdown** `enabled` + `auto_arm`) since no dedicated V6 UI panels are shipped yet, while **Witness** remains opt-in and operator API overrides stay sticky across restarts:

### Highlights
- **Point 1 — Titan Exec/Library Gate:** eBPF LSM hooks (`bprm_check_security`, `mmap_file`, `task_fix_setuid`) and Go-Control policy sync over VGT3, reporting honest `inactive` status when the running kernel omits `bpf` from `/sys/kernel/security/lsm`.
- **Point 2 — Ephemeral Parser Cells (`gedefense-cell-helper.service`):** optional root helper spawner isolating untrusted parser workloads inside namespaces/tmpfs/seccomp/cgroup-v2 sandboxes with burn-on-completion ledgers, `VGTGC2` HMAC IPC, loader-env blocking (`LD_*`, etc.), and control-owned import staging.
- **Point 3 — StyX Egress & C2/Beacon Detection:** kernel egress enforcement + flow correlation with zero overhead bypass in default `mode=off`.
- **Point 4 — Out-of-Band Witness Client:** Ed25519-signed ledger checkpoints, `ledger_epoch` rotation guard, and SSRF/DNS-rebinding-protected outbound dialing.
- **Point 5 — Emergency Lockdown:** XDP/TC egress lockdown latch, hardened composite USB BadUSB classification, broker freeze (including 15-char `comm` truncation), and operator-latched recovery.
- **UI & Release Alignment:** updated dashboard shell/i18n branding (`LINUX DEFENSE // V6`), artifact naming (`VGT_GeDefense_V6_6.0.0_*`), and host validation checks.

## 5.2.0 — 2026-11-14 — Security Release

This is the security release for the independent deep audit
**VGT-AUDIT-20261114-GD51**. The audit reported 36 findings in six attack chains
and blocked the 5.1.0-beta.3 release gate; 5.2.0 fixes all 36 findings. The
release is deliberately fail-closed: several behaviors that previously
continued silently now stop and name the condition.

### Highlights

- **Installer and supply chain:** the desktop and server OneClick installers
  verify the Ed25519 release signature and the payload hash before extraction or
  any state change; state and secret paths keep their documented ownership and
  modes (atomic `0600` files); the release-toolchain gate, the SCA status, the
  canonical signed GeoIP sidecar contract and the release-key rotation are
  enforced.
- **Boot attestation:** the boot-trust probe verifies the detached Ed25519
  signature, the live TPM2 PCR values against the pinned policy key and the
  signed fs-verity manifest instead of trusting the JSON document shape.
- **Gateway and authentication:** step-up password change, a process-wide
  Argon2id admission gate, no session-registry leak on rotation, and the
  anonymous `/gateway/version` surface removed.
- **Policy and forensics:** an unverifiable signed policy is quarantined
  unmodified and never re-signed; blocker evaluation no longer disappears when
  Auto-Degrade is off; strict storage AEAD/HistoryMAC; authenticated rotation
  marker; consistent incremental ledger verification.
- **API, L7, feeds and Airlock:** single-decode allowlist removal, a replay
  guard that stays available without forgetting, bounded inline admission slots,
  a finite static-asset rate budget, visible TLS-policy deactivation, the
  ephemeral self-test token, an authenticated threat-intelligence state and a
  staging-root-bound Airlock.
- **Self-protection and response:** own-artifact mismatches are `XDR.SELF_TAMPER`
  and release-blocking unless a signed update window covers the exact bytes;
  RASP exemptions are bound to identity; behavior/FIM/mitigation postures and
  response capacity no longer misreport or lock out.
- **Desktop tray, Rust core and eBPF:** Qt rich-text injection is closed; the
  scan socket, control socket, IPC timestamp window, quarantine commit point and
  canary attribution are hardened; the eBPF producer keeps every wire counter
  exact, uses the explicit neutral marker for mixed batches and walks the full
  cgroup-v2 ancestry for LSM policies.

### Behavior and breaking changes

- An unverifiable startup policy is quarantined unmodified and is **not**
  re-signed automatically. Promotion stays refused until an explicit operator
  recovery re-establishes the signed policy via the documented `RETURN:OBSERVE`
  transition.
- Legacy plaintext operational histories/runtime settings are **refused**, not
  migrated; strict AEAD/HistoryMAC is required.
- Changing the gateway password requires the current password (step-up) and
  interactive sudo/polkit re-authentication; the `NOPASSWD` rule for the helper
  was removed.
- An unauthenticated evidence-rotation marker from an older version is refused;
  an interrupted rotation needs out-of-band verification/operator action.
- External scripts using the former static L7 self-test header are rejected; the
  reserved path requires the process-local ephemeral token.
- `GET /gateway/version` returns 404. `/gateway/livez` remains the only anonymous
  health answer and contains no build metadata.
- Boot trust without the pinned keys and signed fs-verity manifest reports
  `NOT_AVAILABLE`/`WARNING`, never a positive claim; a missing GeoIP sidecar
  makes the resolver unavailable (fail-closed).
- The eBPF object and the Rust core implement one wire contract (batch ≤ 255,
  neutral marker `protocol = 0`) and must come from the same release.
- **Gateway password migration under the shipped sandbox (carry-over fix):** the
  `gedefense-access` unit keeps `ProtectSystem=strict` and a read-only release
  tree, but lists its own `/etc/vgt/gedefense-access` credential directory as a
  documented writable path. A legacy PBKDF2 password record is therefore
  atomically replaced with Argon2id after the first successful login. No other
  sandbox directive is relaxed; run `systemctl daemon-reload` after installing
  the unit.

### Upgrade steps

1. Back up the operational state directory and the signed policy document.
   Do not delete a quarantined policy: the unmodified document and its forensic
   copy are the evidence an operator recovery needs.
2. Install 5.2.0 with the signed OneClick installer / signed source archive and
   verify the asset hash and Ed25519 release signature first.
3. Install the systemd units shipped with this release and run
   `systemctl daemon-reload`. The units keep `ProtectSystem=strict`,
   `ReadOnlyPaths` and only the documented `ReadWritePaths` (for example
   `/run/gedefense`, `/run/vgt-gedefense-l7`, `/sys/fs/cgroup/vgt-cells`,
   `/var/lib/vgt/gedefense`, `/etc/vgt/gedefense-access`); do not widen the
   sandbox to work around a path.
4. Deploy the Rust core and the eBPF object from this same release. A mixed
   core/eBPF pair is refused or loses samples, because the wire contract
   changed.
5. **Boot-trust anchors:** on AstraeaOS, provision the pinned Ed25519
   attestation/TPM public keys and the operator-signed fs-verity manifest under
   `/usr/share/astraeaos/boot-trust/`, and enable the updated
   `astraeaos-boot-attestation` producer that writes
   `/run/astraeaos/boot-attestation.json` and its `.sig`. Without them boot
   trust is reported as unavailable/warning. On non-AstraeaOS hosts boot trust
   stays explicitly unavailable and is never presented as verified.
6. **GeoIP:** after the upgrade, re-generate and re-sign the local dataset with
   `sudo python3 scripts/update-geoip-db.py /var/lib/vgt/gedefense/geoip.csv` so
   `geoip.csv.sha256` (canonical `vgt.gedefense.geoip-integrity.v1` JSON) and,
   for signed deployments, `geoip.csv.sig` match the installed CSV. A copied
   legacy CSV without a matching sidecar is refused.
7. **Rotation marker migration:** if a rotation marker from a pre-5.2.0 start
   exists and is unauthenticated, the start refuses it. Verify the sealed
   archive/evidence chain out of band, then let the documented operator recovery
   path finish or discard the pending rotation.
8. **Operator recovery after policy tamper:** investigate the quarantined policy
   document and its forensic copy, then re-establish the signed policy with the
   explicit `RETURN:OBSERVE` transition. Automatic promotion remains blocked
   while the quarantine is active.
9. **Release toolchain host:** build/validate the release on a host with
   **Node.js 22.16.0** and **Go 1.27.3** (Rust stable 1.97.1, eBPF nightly
   `nightly-2026-07-16`, bpf-linker 0.10.3 per `TOOLCHAINS.lock`). Older host
   toolchains are refused by the release gate.
10. Run `scripts/tests/run_release_tests.sh` and the target-host qualification
    gates; treat SKIP lines as "not executed", never as PASS.

### Known residual risks

- **Not testable in this offline environment (NOT_TESTED/BLOCKED):** live
  TPM2/fTPM and fs-verity measurements, the target-kernel eBPF verifier/XDP
  attachment, and the offline SCA scanners (scanner binaries/network not
  available). These remain mandatory target-host qualification items and are not
  claimed as verified here.
- **Core and eBPF must ship together:** the batch limit/neutral-marker wire
  contract changed; pairing a 5.2.0 core with an older eBPF object (or the
  reverse) is unsupported.
- **Quarantine under a read-only sandbox:** a file on a path the service may
  read but not modify (`ProtectSystem=strict`, `ReadOnlyPaths`, read-only
  mounts) cannot have its source removed. The quarantine transaction aborts
  fail-closed with an explicit error instead of reporting success while the
  object stays in place; an operator with write access is required.
- **ReplayGuard capacity:** the bounded cache stays available under pressure,
  but more than `maxEntries + maxRetained` distinct identifiers inside one
  replay window can push the oldest fingerprint out of the retained table; the
  residual is bounded by the window and the per-scope quota.
- The 70 VGT-100 controls that were already `NOT_TESTED` remain open (see
  `SECURITY.md` and `docs/audits/PRODUCTION-BETA-GATE.md`); this release does not claim full
  VGT-100 coverage.

## 5.1.0-beta.3 — 2026-10-29 — Feed self-healing and CVE response

This release makes the signed threat-intelligence feed recover itself from the bootstrap failure that previously required an operator:
`feeds.local_signing=true` + an existing operator key + no pinned public key now self-pins through a rotation-safe marker. A changed key with the old marker fails closed and needs an explicit pin.

It also ships the CVE-2026-98432 advisory and MPTCP/TCP exposure probes, a managed MPTCP mitigation target that the guard actively re-asserts alongside the user-namespace record, and the permission-aware mitigation-probe fix. Permission-limited probes are reported as `UNOBSERVED` instead of being silently skipped. Kernel exposure remains visible; a kernel update is still the only fix for the UAF.

## 5.1.0-beta.2 — 2026-10-27 — Security hardening

Security hotfix for 5.1.0-beta.1. Trusted editor scope is limited to exact VGT actions and XSS findings only; sensitive L7 limits remain active; revocation persists across restarts; loopback/weak-salt/fail-open bridge states are rejected; installer ordering/trust/rollback are corrected.

> **ALPHA:** The WordPress bridge is an alpha feature, not production-ready. Update before exposing it. A compromised WordPress holding the shared secret can forge records; see SECURITY.md.


# Release Notes

## 5.1.0-beta.1 — 2026-10-27

- CMS detection and configurable CMS Defense relaxation (WordPress / Joomla! / TYPO3 / Laravel).
- Encrypted GeDefense WP ↔ Linux bridge (ALPHA): secret encrypted in the WordPress database, authenticated records in the existing PHP log, two-hour IP/host-bound L7 lease.
- Verified ThroneGuard editor false-positive fix; WAF/protocol/upload/kernel enforcement remains active.
- Updated signed installer and release context; no custom WordPress write path outside its webroot.
- Ecosystem: GeDefense WP — https://github.com/visiongaiatechnology/gedefensewp

> **ALPHA SECURITY NOTICE:** The bridge is an alpha test feature. A compromised WordPress holding the shared secret can forge records. Use only in test/qualification environments; the lease is limited to two hours and admin IP/host. Do not treat this release as production-ready.


# VGT GeDefense 5.0.0-beta.2-hotfix6 — Clean installable Entenprise release

This is the clean installable 5.0.0-beta.2 release. The source OneClick
installer now hands a fully rendered signed release context to its embedded
full-stack installer, so an actual upgrade no longer stops at the bootstrap
handoff. It contains all hotfix2–5 content:

- inline-L7 POST gate fix,
- WordPress admin rate-limit correction for media-heavy page editing,
- Sir Du / Entenprise mascot and clean four-language READMEs,
- installer toolchain checksum and live-host test-isolation corrections.

The signed installer, release index, SBOM, build provenance, source manifest
and public release key are attached.

# VGT GeDefense 5.0.0-beta.2-hotfix5 — Clean Entenprise release

This is the clean, deployable 5.0.0-beta.2 release. It includes:

- the inline-L7 POST gate fix,
- the WordPress admin rate-limit correction (static/assets do not exhaust the
  dynamic client bucket; preview and save requests are no longer blocked by a
  normal media-heavy page load),
- the official Sir Du / Entenprise mascot on the gateway sign-in page,
- the clean Entenprise READMEs in all four languages with the language image
  preserved and obsolete security advisories removed,
- the corrected installer toolchain checksum and live-host test isolation.

The signed installer, release index, SBOM, build provenance, source manifest
and public release key are attached.

# VGT GeDefense 5.0.0-beta.2-hotfix4 — Installer test isolation correction

This release makes the source OneClick installer buildable and testable on a
host that already runs GeDefense. The control test suite no longer inherits the
live dashboard token path from `defaultConfig()`; it uses an isolated absolute
test path, so upgrades do not fail with spurious 401 responses. Production
configuration and authorization are unchanged.

The release contains the hotfix3 installer checksum correction together with
the hotfix2 L7 POST fix, the Sir Du / Entenprise mascot, the clean Entenprise
READMEs and the embedded gateway asset. Full control tests pass on the live
host without masking.

# VGT GeDefense 5.0.0-beta.2-hotfix3 — Clean release build correction

This release corrects the source-self-contained OneClick installer build. The
pinned Go 1.27.3 archive checksum now matches the official immutable archive, so
a clean installation can download and verify the toolchain without failing
closed. The release contains the same product changes as hotfix2: the L7 POST
gate fix, the official Sir Du / Entenprise mascot, the clean Entenprise READMEs
and the embedded self-hosted gateway asset.

The signed installer, release index, SBOM, build provenance, source manifest
and public release key are attached.

# VGT GeDefense 5.0.0-beta.2-hotfix2 — Entenprise clean release

This is the clean 5.0.0-beta.2 release: it consolidates the inline-L7
duplicate-Content-Length fix, the official Sir Du / Entenprise mascot on the
gateway sign-in page, the unified **Linux Security Fabric - Your Entenprise
System** product line, and cleaned public READMEs in all four languages.

- **L7 gate fix:** ordinary POST bodies reach the upstream again; request
  smuggling detection remains active and is not weakened.
- **Entenprise identity:** the embedded mascot is served from the gateway itself
  (no external runtime asset), with a responsive identity-plane composition and
  an accessible description.
- **Clean documentation:** the obsolete 5.0.0-beta.2 critical advisory and the
  historical 4.x caution block are removed; the "Real Security, Many Feathers"
  language image is preserved in every README.
- **Installer:** the signed `GeDefense-5.0.0-beta.2-OneClick.run` asset is
  rebuilt from this release tag and referenced by all READMEs.

The signed release index, SBOM, build provenance, source manifest and public
release key are attached to the GitHub release.

# VGT GeDefense 5.0.0-beta.2-hotfix1 — Version-label and branding correction

This release corrects the public surface labels of the 5.0.0-beta.2 source tree:
README version/status badges now state 5.0.0-beta.2, the dashboard sidebar
branding states V5 instead of V4, and the installer asset referenced by the
READMEs is rebuilt from this corrected tag. No runtime protection logic changed
relative to 5.0.0-beta.2; the security fixes, signed feeds, deception sensor,
L7 inline producer, truthful protection status and all validation results of
5.0.0-beta.2 remain in force.

# VGT GeDefense 5.0.0-beta.2 — Hotfixes 1–9 Consolidated

This release consolidates nine security and functional hotfixes into the public
source tree. It is a public beta for test and qualification hosts, not a
production certification.

Highlights:

- **Deception:** privileged core-deployed, fanotify-watched canaries with
  automatic incident creation and reversible TTL-bound containment; the core
  ignores its own deployment/verification opens.
- **Threat intelligence:** operator-provisioned Ed25519 signing pipeline,
  exact-byte snapshots, detached manifest verification with TTL/anti-rollback,
  and verified BLOCK-only kernel application that survives release
  reconciliation and control-plane restarts.
- **Application defense:** the inline Unix-socket edge is a first-class
  producer; benign traffic reaches the upstream, SQLi/XSS/LFI/command-injection
  payloads are blocked before it, and the full built-in enforcement scope is
  active.
- **Truthful status:** `protection.effective` is derived from actual kernel,
  XDR, core, Kinetic, L7 and evidence enforcement. The dashboard no longer
  claims full protection from a single release flag.
- **Integrity and platform fallbacks:** FIM/Titan release rebaseline, startup
  self-check status API, local cgroup-v2 Gaia-Cells registry, operator-signed
  local boot-trust baseline and a post-update rebaseline script.
- **Validation:** Go control test suite green, Rust 40/40 tests green, signed
  installer self-test and payload verification pass.

Known limitations remain: public-CA/RFC3161/CRL/OCSP release authenticity and an
externally anchored anti-rollback channel are outside this beta; threat-feed
authenticity is operator-provisioned with a local Ed25519 key, not a public CA.

# VGT GeDefense 5.0.0-beta.1 — Titan Ingress Defense & V5 Beta

**GeDefense powered by VisionGaiaTechnology** enters the V5 Beta line with Titan, a
native Linux module for unauthorized manipulation and contraband injection
(Remote File Planting / Silent Dropping). Titan asks whether a change was
authorized, how it was observed, what response is safe and which independent
evidence exists. It deliberately does not attribute changes to a criminal, an
APT or a state actor.

Highlights:

- trust-aware ingress observations with AUTHORIZED/TOLERATED/UNEXPECTED/COMPROMISED
  and OBSERVE/CONTAIN/STRICT policy;
- bounded inotify coverage, FIM baseline and package-ownership evidence without
  runtime command execution;
- containment only through the encrypted, reversible quarantine transaction path;
- Titan dashboard page with trust distribution, correlation quality, policy,
  review/contain actions and honest unavailable states;
- strengthened security regression gate (19/19 checks), full Go/race suite green,
  V5 version metadata and deterministic source packaging.

Certificate/public-CA, RFC3161 timestamp, CRL/OCSP, externally anchored
anti-rollback and feed-signing trust remain external release blockers and are not
claimed as completed. This beta is a code-and-runtime candidate, not a public
certification.

# VGT GeDefense 4.0.1 — Universal Linux Release

**GeDefense powered by VisionGaiaTechnology** promotes the encrypted full-stack
security fabric into a universal systemd Linux integration. The Go control
plane, Rust response core and Rust eBPF/XDP data plane retain the Beta 5 trust
separation while the installer, local application, readiness boundary and
release gates become distribution-aware.

The supported integration families are Debian/Ubuntu, Fedora/RHEL-compatible,
Arch Linux and openSUSE. AstraeaOS-specific Gaia Cells, SDDM and boot adapters
remain conditional and are never imposed on another distribution.

This release also adds a native L7 application-security plane implemented inside the existing Go control plane with standard-library facilities only. It can operate as a local inspection service or as an explicitly enabled Unix-socket inline gate in front of a statically configured local application upstream. No additional scripting engine, plugin runtime, database, WAF service or third-party Go module is introduced.

The L7 pipeline applies bounded canonicalization and structured parsing before modular detection, enforces shared host-wide admission and memory budgets, excludes authentication secrets from inspection state, routes uploaded files through the existing Airlock path, and emits hashed evidence into XDR. Web-only evidence remains alert-only for destructive host-response scoring; active process containment still requires independent process/network evidence under the existing release gate.

XDR incident-ledger integrity now has an explicit fail-closed recovery path. A damaged HMAC-linked incident chain is never silently truncated or deleted: GeDefense archives the raw chain and head checkpoint under root-only storage, emits a SHA-256 recovery manifest, rechecks that the source did not change during archival, preserves the existing authentication/storage keys, creates a fresh empty chain crash-safely and verifies it from disk. XDR leaves `DEGRADED` only when the incident ledger was the sole XDR degradation and all mandatory Evidence Ledger commits succeed; Canary/Enforce promotion remains a separate operator action.

The same hardening pass fixes the underlying incident-authentication edge case observed in beta testing: attack-story Merkle roots and incident-ledger chain hashes no longer share `record_hash`. Attack-story proof material is stored as `evidence_root`; the ledger `record_hash` is computed from a canonical incident with that chain field blank, making append and later verification deterministic.

The release preserves the existing Command Center design and gives the public login the same visual identity, versioning and security language. German, English, Russian and Simplified Chinese (`zh-CN`) are available without loading external assets. The localization layer validates exact catalog-key and interpolation-placeholder parity at startup, and the release includes a dependency-free static i18n audit for all Command Center tabs, dialogs and operation feedback. The optional support panel contains only operator-visible addresses and a direct PayPal link; no payment SDK or tracker is embedded.

Sensitive operational state is encrypted at rest with AES-256-GCM. AAD binds every envelope to its schema, node, purpose, canonical storage path and sequence. Separate HMAC-derived subkeys prevent cross-purpose ciphertext reuse. New gateway credentials use Argon2id; valid legacy PBKDF2 records are upgraded after successful login.

The security pass covers browser XSS sinks, CSP, CSRF, login/session bypass, Host-header routing, reverse-proxy header leakage, backend bearer isolation, SSRF, path handling, RCE primitives and encrypted-state tampering. Automated regression tests and `scripts/security-audit.sh` enforce the critical properties.

The release still reports full-stack installation success only after the target host compiles the Rust core and eBPF object, the destination kernel verifier accepts XDP, the interface attachment succeeds and authenticated Go/Rust IPC reports the core online.

Swarm/Mesh remains intentionally outside this beta. A public source tag is not
a host qualification: the concrete kernel, verifier, NIC/XDP mode and systemd
activation must pass the privileged Beta v4 host gate before binary release.
