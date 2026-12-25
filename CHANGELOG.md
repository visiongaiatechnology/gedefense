# Changelog

## 7.0.0 — 2026-12-25 — Modulare V7-Architektur, Glass Amethyst UI, RedHard-Härtungen (GF-004/006/007/009) & Test-Mode *(Current release — Quellstand)*

Großes Architektur-, UI- und Härtungs-Release auf Basis von **`6.4.5`**. Alle Schichten (L1 → 2a → 2b → 2c → L3 → L4) werden per `TestArchitectureBoundaries` ohne Allowlist erzwungen; die größte stark zusammenhängende Komponente (SCC) im Go-Root sank von **`192`** (W2C) auf **`94`** (**−51,0 %**).

### 1. Modulare Architektur (Wellen 0–5B & 6; ADR 0004–0011)
- **Go `control/internal/`-DAG (39 Pakete, 140 Kanten, 0 Verletzungen):**
  - Layer 1 (`contracts`, `config`, `secguard`, `releasekey`, `pqc`, `pqc/slhdsa`)
  - Layer 2a (`updater`, `coreipc`, `testmode`, `evidence`) · 2b (`settings`, `policy`) · 2c (`state`)
  - Layer 3 (**21/21**): `edgeproxy`, `flowguard`, `lpeguard`, `webposture`, `workerguard`, `compliance`, `capture`, `feeds` (inkl. TUF-Trust-Core), `deception`, `witness`, `gaiacells`, `parsercells`, `lockdown`, `integrity` (FIM/Chronos/BootTrust/Hardening/Mitigation), `kinetic`, `styx` (Egress/Beacon/Phase-2/Syncer/Cgroup), `titan/integrity`, `titan/exec`, `l7` (34 Dateien ≤500 Z., stdlib-only), `xdr/sensors`, `xdr/core`.
  - Layer 4: **`internal/httpapi`** (14 Handler-/Infrastruktur-Module inkl. `rbac_crypto`, `test_mode`, `undo`, `compliance`, `transactions`, `feeds`, `integrity`, `titan_styx`, `updates`, `kinetic`, `xdr`, `defense`, `permits`, `antispyware`, `metrics` + `httpapi_test.go`).
- **Rust-Submodule & Doku-Konsolidierung (Welle 6):** `rust/gedefense-ebpf/src/{styx_egress,titan_exec,xdr_kernel}/`, `rust/gedefense-cell-helper/src/sandbox/`, `rust/gedefense-core/src/sysctl_broker/`, 19 Root-Docs in `docs/{architecture,operations,security,audits,compliance}/`, `scripts/check-doc-links.py` (149 MD / 524 Links / 0 broken / `root_md=8`).
- **35 Compat-Fassaden:** 21/35 durch gepinnte `*_compat_test.go` abgesichert; 14 unpinned Zero-Logic-Adapter/Aliases. `cmd/gedefense-control` ist bewusst vertagt (siehe ADR 0011).

### 2. GeDefense V7 UI — Dark-Only Glass Amethyst (ADR 0008)
- 3 dunkle Editionen (**Obsidian Champagne** Default, Amethyst, u. a.) + `Classic 6.4.5`-Fallback (kein Light-Mode), Design-Studio & First-Run-Galerie, lokales SVG-Wasserzeichen, Accordion-Sidebar mit fixem Footer, neue Admin-Übersicht (`#overview` + Unterpunkt Statistic), Login-UX und vollständige `DE`/`EN`/`RU`/`zh-CN`-Parität ohne `unsafe-*`-CSP.

### 3. RedHard-Härtungen & Labor-Fixes (Welle 7)
- **GF-004:** Harter Self-IP-Guard (`self_ip_guard.go`), WP-Cron-Self-Call-Ausnahme (`wpcron_selfcall.go`) und Startup-Self-Heal (`selfheal_startup.go`).
- **GF-006:** CI-Supply-Chain-Härtung (pinned Actions / `persist-credentials: false` / Rustup-Verify).
- **GF-007:** Airlock HTML-Tag-Kontext-State-Machine (`airlock_html_event.go`; `online=true` kein False-Positive mehr).
- **GF-009:** PIE + Full RELRO + stripped + `checksec-gate.sh` Pflichtgate für `gedefense-control` und `gedefense-access`.
- **Test-Mode `block_without_ban` (ADR 0003):** TTL-/CIDR-begrenzte Ban-Unterdrückung unter `/api/v1/test-mode` mit aktiver Erkennung, Blocking und Evidence.
- **FIM L-004 / `previewFabricImport`-Fix / StyX-Ergonomie / Test-Mode-Banner.**

### 4. Versionskonsistenz & Verifikation (`7.0.0`, Quellstand)
- Angehoben auf `7.0.0`: `VERSION`, `control/main.go`, `control/cmd/gedefense-updater/main.go`, `gateway/main.go` (`7.0.0-access`), `rust/Cargo.toml`, `rust/Cargo.lock`, `packaging/arch/PKGBUILD`, `integration/astraeaos/contract.json`, `scripts/oneclick-installer-header.sh`, `scripts/oneclick-source-bootstrap-header.sh`.
- **Gates (Quellstand, Go `1.27.5` auf WSL2 ext4):** `internal-all` 33/33 PASS, `root-full` PASS, `control -race ./...` & `gateway -race ./...` PASS, `TestAPIContractGolden` 164/5/3/15 (30+17 Keys), `TestArchitectureBoundaries` 39 Pakete / 140 Kanten / 0 Verletzungen, `SECURITY AUDIT PASS`, `check-doc-links.py` 149/524/0, `checksec-gate.sh` PASS.
- **Parität vs. `6.4.5`-Baseline:** Code-Zeilen `122.831 → 135.504` (`+12.673`), `Test*` `1993 → 2461` (`missing=0`), `t.Run` `194 → 331`, JSON-Tags `1840 → 1850` (`missing=0`), HTTP-Routen `168 → 171` (`missing=0`).
- **Ehrliche Grenzen (`NOT_TESTED`):** Dieses Changelog dokumentiert den verifizierten **Quellstand** auf `refactor/v7-modularization`. Es wurden noch **keine** signierten `7.0.0`-Release-Artefakte (`OneClick.run`/`AB-Update`) gebaut oder live auf einem Produktionsserver/VM ausgerollt; `rust`-Release-Build und Live-VM-Smoke für `7.0.0` stehen vor dem Release-Tag noch aus.

## 6.4.5 — 2026-12-20 — Kumulatives Release seit `6.4.3`: Kinetic-/L7-/Core-IPC-Fixes, A/B-Updater-Fix, Go 1.27.5 & Anti-Spyware `S20`/`S21`

Konsolidiertes Sicherheits-, Stabilitäts-, Updater- und Anti-Spyware-Release auf Basis von **`6.4.3`** (letztes vorheriges GitHub-Release). Da die interne Zwischenversion **`6.4.4`** nicht auf GitHub veröffentlicht wurde, fasst dieser Abschnitt **sämtliche Änderungen von `6.4.3` bis `6.4.5`** vollständig zusammen.

### Wichtiger Upgrade-Hinweis (`<= 6.4.3` → `6.4.5`)
- **Einmaliges Upgrade per `OneClick.run`:** Bestehende Installationen bis einschließlich **`6.4.3`** müssen **einmalig über `VGT_GeDefense_V6_6.4.5_OneClick.run`** aktualisiert werden. Grund: `6.4.3` prüft A/B-Manifest-Toolchains noch auf exakte String-Gleichheit gegen `go1.27.4` (`manifest toolchain mismatch`), legt `/var/lib/vgt/gedefense/updates/incoming` nicht im Provisioning an (`503 Staging unavailable`) und lädt `#updates` mit dem ungepatchten `updates-render.js`. Ab **`6.4.4`/`6.4.5`** ist der Web-UI-/A/B-Updater-Pfad vollständig repariert.
- **Hinweis für Hosts mit aktivem `titan_exec` (`mode=untrusted`, `lsm_link=pinned`):** Das gepinnte BPF-LSM bleibt auch bei gestopptem `gedefense-core` aktiv. Vor einem direkten `OneClick.run`-Upgrade `titan_exec` kurzfristig per API (`PUT /api/v1/settings/titan_exec`) auf `mode: "observe"` umstellen und direkt nach dem Upgrade wieder auf `mode: "untrusted"` setzen.

### 1. Neu in `6.4.5` — Kinetic-, L7-Korrelation-, Core-IPC- & API-Fixes (`2026-12-20`)
- **Kinetic Unban Tracking Reset (`BUG-01`):** `DELETE /api/v1/blocks/{id}` setzt nun neben dem Kernel-Block auch die In-Memory-Kinetic-Sliding-Window-Buckets, L7-Blockfenster und Backoff-Reputation für die entsperrte IP/CIDR zurück (`control/kinetic_engine.go`: `ResetTargetTracking`, `control/kinetic_response.go`: `ClearTargetReputation`, `control/server_handlers_defense.go`: `deleteBlock`). Legitimer Folgetraffic wird nicht mehr sofort aufgrund alter Zähler erneut gebannt, während neue Angriffe weiterhin normal erkannt werden.
- **HTTP L7 WAF → Kinetic Strike-Korrelation (`BUG-02`):** Durchgesetzte HTTP-L7-WAF-`403`-Blocks (ohne `429`-Rate-Limits) melden nun an `KineticEngine.IngestL7HTTPBlock` (`control/kinetic_rules.go`, `control/kinetic_probes.go`, `control/l7_engine.go`: `SetHTTPBlockSink`, `control/l7_body_fastpass.go`, `control/main_runtime.go`), erhöhen `l7_strikes_total` (`L7.HTTP.WAF_BLOCK`) und eskalieren Wiederholungstäter (`>= 5` Blocks in `5m`) über `L7.HTTP.REPEATED_BLOCK` — bei unveränderter Management-Allowlist-Immunität.
- **Core-IPC Singleton-Lock & CLI-Guard (`BUG-04` / `CHAIN-001`):** `gedefense-core` validiert CLI-Argumente (`--help`/`-h`/`--version` sowie strikte Ablehnung unbekannter Flags) vor dem Daemon-Start (`rust/gedefense-core/src/main.rs`: `validate_cli_args`) und erwirbt vor dem Unlink/Bind von `core.sock` ein exklusives, nicht-blockierendes `flock(2)` auf `<socket>.lock` (`rust/gedefense-core/src/ipc/server.rs`: `acquire_socket_lock`). Verhindert, dass versehentliche CLI-Aufrufe den IPC-Socket eines laufenden Daemons entfernen und dadurch Wartungs-`XDR_GROUP_CONT`-Freigaben abreißen.
- **Settings-API-Fehlermeldung (`BUG-05`):** `PUT /api/v1/settings` liefert bei unbekannten Modulfeldern nun einen erlaubten, klaren Operator-Hinweis auf `PUT /api/v1/settings/{module}` (`control/server_settings.go`, `control/api_operator_messages.go`).
- **Kinetic Block-Batch-Deduplizierung (`OBS-01`):** `KineticResponseEngine.ExecuteDecision` überspringt redundante Policy-Persists und Zähler-Inflation (`ErrAlreadyEnforced`), wenn ein Kinetic-Block bereits mit vergleichbarer oder maximaler TTL im Kernel aktiv ist (`control/kinetic_response.go`, `control/kinetic_runtime.go`). Exponentieller Backoff bei echten Eskalationen bleibt erhalten.

### 2. Übernommen aus `6.4.4` (erstmals auf GitHub) — A/B-Offline-Updater, Provisioning & Web-UI `#updates`
- **Toolchain-Floor statt exakter Gleichheit (`control/internal/updater/manifest.go`, `control/release_manifest.go`):** `ToolchainSatisfiesMinimum()`, `validateManifestEnvelope()` und `validateReleaseEnvelope()` (im `isABUpgrade`-Pfad für `BeginSignedUpdateWindow`) prüfen `go`, `node`, `rust`, `rust-ebpf` (`nightly-YYYY-MM-DD`) und `bpf-linker` als Mindestversion (`>= expected`) bei strikter Formatprüfung statt per `!=`. Ältere oder fehlerhafte Strings werden weiterhin fail-closed abgelehnt (`ErrManifestToolchain`).
- **Upload-Staging-Rechte im Provisioning (`packaging/scripts/gedefense-provision`):** Legt `/var/lib/vgt/gedefense/updates/incoming` und `/var/lib/vgt/gedefense/updates-control` explizit mit `0700` für `${CONTROL_USER}:${CONTROL_GROUP}` an (behebt HTTP `503` / `updates.err503`).
- **Web-UI `#updates` Status-/Result-Fix (`control/web/updates/updates-render.js`):** Ergänzt die fehlenden Helfer `asObject()` und `statusLabel()` in `renderLastResult()` und behebt den `ReferenceError` in `loadUpdatesView()`, der trotz `200 OK` fälschlich `STATUS UNKNOWN` anzeigte.

### 3. Übernommen aus `6.4.4` (erstmals auf GitHub) — Anti-Spyware-Härtung (`S20` & `S21`)
- **S21 — Low-and-Slow Credential-/Honey-Read-Taint & Korrelation (`rust/gedefense-ebpf/src/{low_slow.rs,xdr_kernel.rs,styx_egress.rs}`, `rust/gedefense-common/src/xdr_kernel.rs`, `control/{xdr_low_slow.go,coreipc_xdr_kernel.go,xdr_kernel.go,styx_policy.go,xdr.go}`):**
  - Neuer Kernel-Probe-Vertrag (`KERNEL_PROBE_KIND_LOW_SLOW_OPEN = 5`, `PATH_PROBE_BYTES = 64`) erkennt im `openat`-Pfad (`low_slow_credential_pattern`) wiederholte Zugriffe auf User-Space-Credential-/Honey-Dateifamilien außerhalb der fixen `CRED_GUARD`-Inodes (`observe`-Audit ohne Einzelzugriffs-Blockade).
  - Nach `>= 2` Opens im `10 s`-Fenster belegt `note_low_slow_open()` die TGID in `LOW_SLOW_TAINT` (`LruHashMap`, `4.096` Einträge, `120 s` TTL); `styx_egress.rs` droppt ausgehenden Traffic (inkl. Loopback) der getainteten TGID bis Ablauf des Taints.
  - Die Control Plane korreliert gestaffelte Opens (`60 s`-Fenster, `>= 3` Opens, `>= 2` Muster) und kleine Loopback-Beacon-Flows (`<= 4096 B`) zu deduplizierten `XDR.S21.LOWSLOW_BEACON` / `xdr.low_slow_exfiltration`-Incidents (`5 min` Cooldown).
- **S20 — Syslog-Saturation- & Timestamp-Skew-Guard (`control/xdr_syslog_guard.go`, `control/xdr_lineage.go`):**
  - Read-only, `O_NOFOLLOW`-gebundener Tail-Watcher für `/var/log/syslog` (`<= 4 MiB`/Poll, RFC3164 und ISO-8601/RFC5424). Meldet deduplizierte `XDR.S20.LOG_SATURATION` / `xdr.log_saturation_skew`-Incidents bei Tag-Bursts (`>= 250` Zeilen / `5 s`) oder `ts=`-Abweichungen (`> 10 s`), ohne Systemuhr oder Dienste zu verändern; bei fehlendem/unlesbarem Syslog wird ehrlich keine Telemetrie gemeldet.

### 4. Toolchain, Versionskonsistenz & Build-Provenance
- **Go `1.27.5` (`TOOLCHAINS.lock`, `control/go.mod`, `gateway/go.mod`, `scripts/verify-release-toolchains.sh`, `.github/workflows/ci.yml`):** Release-Toolchain-Floor und CI-Workflows einheitlich von `go1.27.4` auf `go1.27.5` angehoben.
- **Versionskonsistenz (`6.4.5`):** `VERSION`, `control/main.go`, `control/cmd/gedefense-updater/main.go`, `gateway/main.go`, `rust/Cargo.toml`, `rust/Cargo.lock`, `packaging/arch/PKGBUILD`, `integration/astraeaos/contract.json`, `scripts/oneclick-installer-header.sh` und `scripts/oneclick-source-bootstrap-header.sh` einheitlich auf `6.4.5` (`7` `dist/`-Artefakte kohärent, `VGT4`).
- **Commit (Release-Build):** `5197f7dfd19c3c3c7ecbb6578eb7866cbdc80a57` (`tree_clean: true`, `reproducibility_verified: true`).

### 5. Verifikation & Live-Rollout (`2026-12-20`)
- **Tests & Release-Gates (Exit `0`):**
  - Go: `go test -race -count=1 -v -run 'TestBUG01|TestBUG02|TestOBS01|TestBUG05' .` (`4/4` PASS), `go vet ./...`, Regression-Suite `TestKinetic|TestL7|TestSettings|TestBlock|TestBUG|TestOBS` (`-race`, PASS).
  - Rust: `cargo +1.97.1 test -p gedefense-core --locked` (**`349 passed; 0 failed; 5 ignored`** inkl. `v645_cli_and_lock_tests`), `gedefense-cell-helper` (**`49 passed; 0 failed; 1 ignored`**).
  - Supply-Chain & Audit: `SECURITY AUDIT PASS` (`45/45` Checks), `DIST CONSISTENCY PASS` (`7` Artefakte @ `6.4.5`), finale Offline-Signaturprüfung (fail-closed) PASS, `SHA256SUMS` verifiziert.
- **Live-Verifikation auf VGT-Produktivserver (`6.4.4` → `6.4.5`, 6/6 Checks PASS):**
  - `current -> /opt/vgt/gedefense/releases/6.4.5`, `previous -> 6.4.4`, Release-Floor `6.4.5`.
  - Alle Dienste `active` (`gedefense-core`, `gedefense-control`, `gedefense-access`, `gedefense-cell-helper`, `gedefense-capture-helper`, `gedefense-updater.path`).
  - Kernel-eBPF/Persistence Guard: `attached=0x47f paths=265 execs=7 drift=0 verify_errors=0`, `link_replace_ok=4, link_replace_fail=0`, `map_pin_adopt_ok=23, map_pin_adopt_fail=0`, `titan-exec:untrusted`, `lockdown=armed`.
  - XDR-Startup-Baseline: `checked=5 mismatched=0 tampered=0 paths=none`; `xdr-baseline.json` **3/3** exakter SHA-256-Match (`control`, `core`, `access`).
  - `/api/v1/release` & `/api/v1/status`: `version="6.4.5"`, `phase="enforce"`, `ready=true`, `blockers=null`, `kernel_policy_state="verified-enforce"`, `protection.level="full"` (`gaps=[]`), `xdr.mode="enforce"`, `xdr.degraded=false`, `core_connected=true`, `525` aktive IP-Blöcke erhalten.
  - Updater-Pin: `gedefense-updater 6.4.5`, Slot-0-Pin `a9f1c59cab4bd6520b0435ac686bc26a28ad6373666f64f1b7abca1d6446986f` (`overlap=none`).
  - Live-Tests der Fixes: `gedefense-core --version` → `6.4.5` (`core_connected` bleibt `true`, `BUG-04`); `PUT /api/v1/settings` liefert `HTTP 400` mit Modul-Hinweis (`BUG-05`).
- **Signierte Release-Artefakte (`6.4.5`):**
  - `VGT_GeDefense_V6_6.4.5_OneClick.run` (`SHA256: cb9903015943249fd7c88157238f688879f145b7d4a067e104f83adc2ae56315`)
  - `VGT_GeDefense_V6_6.4.5_Source.zip` (`SHA256: f041faee1357bb7fd5bec2eb18a2024a389f4b0767747b3994dca98d657a5dc5`)
  - `SHA256SUMS`, `SOURCE-MANIFEST.sha256`, `sbom.spdx.json`, `build-provenance.json`, `release-manifest.signed.json`, `release-index.signed.json`, `pqc-root-keys.json`.

### 6. Ehrlich `NOT_TESTED` & Offene Follow-ups
- **Anti-Spyware-Benchmarks (`S16`–`S21`, gemessen auf `6.4.4`, gültig als Baseline für `6.4.5`):** Zwei frische, seed-variierte VM-Läufe (`2026-12-18`, `n=2`, `10` Cases = `9` Attack + `1` Benign; siehe [`docs/ANTISPYWARE.md`](docs/ANTISPYWARE.md)):
  - **Run 1** (`seed=2538447509838151302`, `72.83 s`): **`9/9` Attack `DETECTED` & `PREVENTED` (`100.0%` TPR)**; `AS-BENIGN-01` wurde in Run 1 per `TITAN.EXEC_DENIED` (`rc=126`, `PARTIAL` — 1 FP) gestoppt.
  - **Run 2** (`seed=8070014453140040435`, `82.14 s`): **`9/9` Attack `DETECTED` & `PREVENTED` (`100.0%` TPR)**; `AS-BENIGN-01` sauber durchgelassen (`rc=0`, **`0.0%` FP**).
  - Da `6.4.5` ausschließlich Bugfixes außerhalb der `S16`–`S21`-Logik enthält, gelten die `6.4.4`-Anti-Spyware-Werte als aktuelle Baseline für `6.4.5` (noch kein separater `6.4.5`-VM-Re-Run).
- **7-System-Gesamtvergleich (WAF / NetIDS / Malware / Lynis / GoTestWAF):** Der vollständige 7-System-HardRed-`1.3`-Lauf stammt unverändert aus **`6.4.3`** (`92.00 ± 1.40 / 100`, GoTestWAF `89.93% TP / 0.00% FP`).
- **Live-Web-UI-A/B-Upload:** Ein produktiver Web-UI-Upload eines signierten `>= 6.4.5`-A/B-Bundles gegen das reparierte `>=`-Toolchain-Gate ist nach dem `OneClick`-Upgrade noch `NOT_TESTED`.
- **Live-`BUG-02`-Probe auf Labor-VM:** Die Labor-VM befand sich nach Entfernen des alten Pentest-Host-Only-Blocks in `observe`; `BUG-02` ist per `go test -race` (`TestBUG02L7HTTPBlocksIncrementKineticStrikesAndEscalate`) verifiziert, ein gezielter Live-`enforce`-`403`-Durchlauf folgt im nächsten VM-Run.
- **Follow-up für `6.4.6` (`unattended-upgrades` / `dpkg` unter `ransom_sensor`):** Auf dem VGT-Produktivserver wurde beim Upgrade festgestellt, dass ein nächtlicher `unattended-upgrades`/`dpkg`-Lauf (`libpython3.12`) unter `6.4.4` im Zustand `T+` (`SIGSTOP`) festhing und im Wartungsfenster per `SIGCONT` sauber abgeschlossen wurde. Die explizite Wartungserkennung für `unattended-upgrades`/`dpkg` sowie ein CLI-Wartungsfenster für gepinntes `titan_exec` stehen als Follow-up für `6.4.6` an.

## 6.4.4 — 2026-12-18 — GeDefense A/B-Updater-Fix, Web-UI-Upload-Repair, Go 1.27.5 & Anti-Spyware-Härtung (S20/S21) *(Interne Zwischenversion — nicht auf GitHub veröffentlicht; vollständig in `6.4.5` enthalten)*

Wartungs-, Updater-Kompatibilitäts- und Anti-Spyware-Release auf Basis von `6.4.3`. Behebt drei Blocker im nativen A/B-Offline-Updater (fehlende Staging-Verzeichnisrechte im Provisioning, `ReferenceError` im `#updates`-Frontend und die zu starre exakte Toolchain-Prüfung gegen ältere Hosts), hebt die Go-Release-Toolchain auf `go1.27.5` an und ergänzt Kernel-/Control-Plane-Erkennung für Low-and-Slow-Credential-Exfiltration (`S21`) sowie Syslog-Saturation-/Timestamp-Skew (`S20`).

### Wichtiger Upgrade-Hinweis (`<= 6.4.3` → `6.4.4`)
- Bestehende Installationen bis einschließlich `6.4.3` müssen **einmalig über `VGT_GeDefense_V6_6.4.4_OneClick.run`** aktualisiert werden. Grund: `6.4.3` prüft Manifest-Toolchains noch auf exakte String-Gleichheit gegen `go1.27.4` (`manifest toolchain mismatch`), legt `/var/lib/vgt/gedefense/updates/incoming` nicht im Provisioning an (`503 Staging unavailable`) und lädt `#updates` mit dem ungepatchten `6.4.3`-`updates-render.js`. Ab `6.4.4` ist der Web-UI-/A/B-Updater-Pfad vollständig repariert.

### A/B-Offline-Updater, Provisioning & Web-UI (`#updates`)
- **Toolchain-Floor statt exakter Gleichheit (`control/internal/updater/manifest.go`, `control/release_manifest.go`):** `ToolchainSatisfiesMinimum()` und `validateManifestEnvelope()` bzw. `validateReleaseEnvelope()` (im `isABUpgrade`-Pfad für `BeginSignedUpdateWindow`) prüfen bei A/B-Manifesten `go`, `node`, `rust`, `rust-ebpf` (`nightly-YYYY-MM-DD`) und `bpf-linker` künftig als Mindestversion (`>= expected`) bei strikter Formatprüfung statt per `!=`. Ältere oder fehlerhafte Toolchain-Strings werden weiterhin fail-closed abgelehnt (`ErrManifestToolchain`). Abgesichert durch `TestVerifyAllowsNewerToolchainMinimums`, zusätzliche Negativfälle in `control/internal/updater/verify_test.go` sowie `TestBeginSignedUpdateWindowABAcceptsNewerGoToolchain` in `control/xdr_update_window_test.go`.
- **Upload-Staging-Rechte im Provisioning (`packaging/scripts/gedefense-provision`):** Legt `/var/lib/vgt/gedefense/updates/incoming` und `/var/lib/vgt/gedefense/updates-control` explizit mit `0700` für `${CONTROL_USER}:${CONTROL_GROUP}` an, sodass der nicht-privilegierte Control-Plane-Dienst trotz `updates:0750:root:gedefense` Uploads in `ensureUpdateDirs()` entgegennehmen kann (behebt HTTP `503` / `updates.err503`).
- **Web-UI `#updates` Status-/Result-Fix (`control/web/updates/updates-render.js`):** Ergänzt die fehlenden lokalen Helfer `asObject()` und `statusLabel()` in `renderLastResult()`. Behebt den `ReferenceError` in `loadUpdatesView()`, der trotz `200 OK` von `/gateway/updates/status` fälschlich `STATUS UNKNOWN`, `updates.errUnknown` und `"The status endpoint returned no known schema"` anzeigte.
- **Installer-Versionskonsistenz (`scripts/oneclick-installer-header.sh`, `scripts/oneclick-source-bootstrap-header.sh`):** `SETUP_VERSION` und `PRODUCT_VERSION` auf `6.4.4` aktualisiert.

### Anti-Spyware-Härtung (`S20` & `S21`, eBPF + Rust + Go)
- **S21 — Low-and-Slow Credential-/Honey-Read-Taint & Korrelation (`rust/gedefense-ebpf/src/{low_slow.rs,xdr_kernel.rs,styx_egress.rs}`, `rust/gedefense-common/src/xdr_kernel.rs`, `control/{xdr_low_slow.go,coreipc_xdr_kernel.go,xdr_kernel.go,styx_policy.go,xdr.go}`):**
  - Erweiterter Kernel-Probe-Vertrag (`KERNEL_PROBE_KIND_LOW_SLOW_OPEN = 5`, `PATH_PROBE_BYTES = 64`): erkennt im `openat`-Pfad (`low_slow_credential_pattern`) wiederholte Zugriffe auf User-Space-Credential-/Honey-Dateifamilien außerhalb der fixen `CRED_GUARD`-Inodes (`observe`-Audit ohne Einzelzugriffs-Blockade).
  - Nach `>= 2` Opens im `10 s`-Fenster belegt `note_low_slow_open()` die TGID in der begrenzten `LruHashMap` `LOW_SLOW_TAINT` (`4.096` Einträge, `120 s` TTL); `styx_egress.rs` droppt ausgehenden Traffic (inkl. Loopback) der getainteten TGID bis Ablauf des Taints.
  - Die Control Plane korreliert gestaffelte Opens (`lowSlowOpenWindow = 60 s`, `lowSlowMinOpens = 3`, `lowSlowMinPatterns = 2`) und kleine Loopback-Beacon-Flows (`<= 4096 B`) zu deduplizierten `XDR.S21.LOWSLOW_BEACON` / `xdr.low_slow_exfiltration`-Incidents (`5 min` Cooldown; Unit-Tests in `control/xdr_low_slow_test.go`).
- **S20 — Syslog-Saturation- & Timestamp-Skew-Guard (`control/xdr_syslog_guard.go`, `control/xdr_lineage.go`):**
  - Read-only, `O_NOFOLLOW`-gebundener Tail-Watcher für `/var/log/syslog` (`<= 4 MiB`/Poll, unterstützt RFC3164 und ISO-8601/RFC5424). Meldet deduplizierte `XDR.S20.LOG_SATURATION` / `xdr.log_saturation_skew`-Incidents bei Tag-Bursts (`>= 250` Zeilen / `5 s`) oder `ts=`-Abweichungen (`> 10 s`), ohne Systemuhr oder Dienste zu verändern; bei fehlendem/unlesbarem Syslog wird ehrlich keine Telemetrie gemeldet (Tests in `control/xdr_syslog_guard_test.go`).

### Toolchain, CI & Dokumentation
- **Go `1.27.5` (`TOOLCHAINS.lock`, `control/go.mod`, `gateway/go.mod`, `scripts/verify-release-toolchains.sh`, `.github/workflows/ci.yml`):** Release-Toolchain-Floor und CI-Workflows einheitlich auf `go1.27.5` aktualisiert.
- **Dokumentation & Benchmarks (`README.md`, `README.de.md`, `README.ru.md`, `README.zh.md`, `benchmarks/vgt-hardred-6.4.3/`):** Explizite `BETA`-Ausweisung, Hinweis „nicht extern auditiert“, offene Dokumentation der GoTestWAF-/CRS-3.3.5-Kalibrierung, nachrechenbare In-Scope-Efficacy-Formel, Code-/Testabdeckungs-Tabelle und Ablösung der alten `6.3.0`/`6.4.0`-Benchmark-Altlasten durch `vgt-hardred-6.4.3`.

### Verifikation & Live-Rollout (`2026-12-18`)
- **Tests & Gates:** `go test -race ./internal/updater -run TestVerify` PASS (`1.210s`), `go test -race . -run "TestBeginSignedUpdateWindow|TestToolchain"` PASS (`1.205s`), `make test-fast` (`go1.27.5` inkl. `node --check` und `scripts/security-audit.sh`) PASS, `release-tool.py gate-tree --require-clean` PASS (`1645` Dateien), `scripts/verify-dist-consistency.sh` PASS (`7` Artefakte @ `6.4.4`, `VGT4`), `gedefense-updater --verify-bundle` PASS (`hybrid_verified: true`, Signer `ed25519:39d5193523001937`).
- **Live-Server (`prod-node.example.com` *(VGT-Produktivserver)*):** Upgrade `6.4.3 → 6.4.4` per `VGT_GeDefense_V6_6.4.4_OneClick.run` (`SHA256: 6ba4877c1cf23752e71aa116828745d6c48da546d20851b240fecba4d62c4dfb`). Nach Neustart: alle 6 Units `active`, eBPF `attached=0x47f` / `verify_errors=0`, `phase=enforce`, `kernel_policy_state=verified-enforce`, `protection.level=full`, `xdr.degraded=false`, `xdr startup baseline check: checked=5 mismatched=0 tampered=0`, Slots `current -> 6.4.4` / `previous -> 6.4.3`, `gedefense-updater 6.4.4`, `/var/lib/vgt/gedefense/updates/incoming` & `updates-control` beschreibbar (`STAGING_WRITABLE_OK`).
- **Signierte Release-Artefakte (`6.4.4-release-assets`):**
  - `VGT_GeDefense_V6_6.4.4_OneClick.run` (`SHA256: 6ba4877c1cf23752e71aa116828745d6c48da546d20851b240fecba4d62c4dfb`)
  - `VGT_GeDefense_V6_6.4.4_AB-Update.tar.gz` (`SHA256: 2be430cefafaf4b06b1cac95fe9ec2aff5c4b10cc6f81dc848f24d75c1c395f9`)
  - `VGT_GeDefense_V6_6.4.4_Source.zip`, `SHA256SUMS`, `sbom.spdx.json`, `build-provenance.json`, `release-manifest.signed.json`, `release-index.signed.json`.
- **Ehrlich `NOT_TESTED`:** Live-Web-UI-Upload-Durchlauf eines `6.4.5`-A/B-Bundles gegen das neue `>=`-Toolchain-Gate von `6.4.4` (nur per `OneClick` und Go-Unit-/Window-Tests geprüft) sowie separater HardRed-1.3-`S20`/`S21`-VM-Lauf auf Ziel-VM.

## 6.4.3 — 2026-12-11 — GeDefense L7 WAF Calibration, Canonicalization & Incident-Log-DoS Hardening

Sicherheits-, Erkennungs- und Stabilitäts-Release auf Basis von `6.4.2`. Kalibriert die L7-WAF-Erkennung auf das bestehende `BlockScore=90`-Gate, erweitert die Kanonisierung/Decodierung (inkl. `Base64Flat` mit `/` und `+`), behebt den False Positive auf technischen JS-Texten, verhindert Incident-Log-Budget-DoS unter WAF-Bursts und hält die WAF im XDR-`degraded`-Zustand fail-closed aktiv.

### L7 WAF Calibration, Decoder & Incident-Log-Hardening
- **Score-Kalibrierung & Prefilter (`control/l7_detectors.go`, `control/l7_detector_prefilter.go`):** High-Confidence-Regeln (`SQLI.*`, `PATH.TRAVERSAL/UNC`, `XSS.*`, `SSTI.GADGET`, `DESERIALIZE.*`, `CMD.*`, `NOSQL.*`, `SSI.DIRECTIVE`, `ENCODING.OVERLONG_UTF8`, `XXE.*`) auf `≥ 90` kalibriert; schwache Heuristiken bleiben unter `90`. Neue Literal-Prefilter sparen unnötige RE2-Läufe.
- **Decoder & Kanonisierung (`control/{l7_decode.go,l7_candidates.go,l7_candidates_query.go,l7_normalize.go,l7_canonical_643.go}`):** Segmentweise **und** ganzheitliche `URLPath`-Base64Flat-Prüfung (bewahrt `/` und `+`), Raw-Formular-Kandidaten vor `url.ParseQuery`, Overlong-UTF-8-Kanonisierung/-Blockierung, semikolonlose HTML-Entities, `$IFS`, Shell-Quote-Splitting, VBS-Konkatenation sowie Raw-`XMLBody`-Kandidaten.
- **CRS-nahe Regelfamilien & Context-Aware XSS:** Ergänzungen für NoSQL, SSI, SQLi (`(select(0)from(...))`, `DECLARE @`, `JSON_EXTRACT`, `xp_cmdshell`), Shell/RCE, Prototype Pollution und XXE (`<!DOCTYPE`/`<!ENTITY` auch bei malformed XML). `L7.XSS.ACTIVE_URI` prüft tag-/attribut-/call-kontextbezogen (`"JavaScript: Basics of JavaScript Language"` bleibt `200`).
- **Incident-Log-DoS-Schutz & fail-closed L7-Gate (`control/{xdr_l7.go,xdr_incidents.go,l7_engine.go}`):** `l7IncidentFingerprint` dedupliziert versiegelte Incident-Logs auf `Remote-IP + Host + sortierte Rule-IDs`, `ensureIncidentLogHeadroom` rotiert ab 90 % Budget proaktiv vor dem Append, und `l7ReleaseGateAllowsBlock` hält L7-Blocking bei reinem XDR-/Ledger-`degraded` aktiv (Emergency Stop und eigener L7-Ausfall bleiben fail-closed).

### Verifikation (Pentest-VM `03o-gedefense-6.4.3-max`, getrennte GoTestWAF TP/TN-Läufe, `--blockStatusCodes 403` only)
- **API Security (`owasp-api`):** `14 / 14` (`100 %`)
- **Application Security (`app_sec`):** `593 / 657` resolved (`go_test_waf_score = 90,46 %`, `607 / 675` reine `403`, `0` `429`)
- **SSTI (`owasp/sst-injection`):** `24 / 24` (`100 %`)
- **False Positives (`false-pos/texts`):** `141 / 141` `200` (`0,0 %` FP, `0` `429`)
- **VM-Journal:** `0` `incident log size budget`-/WAF-`degraded`-Events während des Bursts.

### Multipart-Upload-Fast-Pass & Airlock-Streaming-Optimierung (Nachbesserung `6.4.3`, `2026-12-13`)
- **Multipart-aware Large-Body-Fast-Pass (`control/l7_body_fastpass.go`):** `l7LargeBodyFastPath` parst bei `multipart/form-data` ≥ 64 KiB sauber die Parts (`MaxMultipartParts`), schließt binäre Datei-Uploads (`part.FileName() != ""`) von Text-WAF-Regexes (`L7.CMD.SUBSTITUTION` etc. auf komprimierten PDF-/Binärstreams) aus und belässt Datei-Inhalte beim Malware-Marker-Scan sowie `l7UploadDetector` + `Airlock`. Nicht-Datei-Formularfelder, Dateinamen, Preamble-/Epilogue-Smuggling sowie defektes/überfülltes Multipart-Framing werden weiter vollständig geprüft.
- **Zero-Alloc-Marker & Airlock-SIMD-Prefilter (`control/airlock.go`, `control/l7_body_fastpass.go`):** `l7BodyMarkerFindings` arbeitet ohne 1:1-Lowercase-Heap-Kopie (`bytesContainsASCIIFold`), und `airlockContentSignals.consumeWithScratch` beschleunigt die `(?i)`-Streaming-Scans über einen verlustfreien SIMD-`bytes.Contains`-Prefilter + `4 KiB`-Chunk-Overlap (2-MiB-PDF-Inspektion `2,73 s` → `~31 ms`). Zudem wurden `dangerousPolyglotPatterns` (`(?i)<\?(?:php|=)?` und `(?i)<%`) auf explizite Script-Tag-Anker (`<?php\b`, `<?=…`, `<%…%>` mit druckbarem Code) präzisiert, da rohe 2-Byte-`<?`/`<%`-Sequenzen in komprimierten PDF-/Bild-Streams und `<?xpacket`-XMP-Headern regulär vorkommen.

## 6.4.2 — 2026-12-09 — GeDefense Vasili Edition (CE · Systemd- & Hosting-Panel-Schutz, L7-Upstream-Watchdog, Kernel-Reboot-Auto-Recovery, Cross-View-BPF-Fix & IPv6 Pre-Conntrack-Härtung)

Stabilitäts-, Incident-Remediation- und Security-Patch-Release auf Basis von `6.4.1`. Behebt die am `2026-12-08`/`2026-12-09` auf `prod-node.example.com` unter Kernel `7.0.0-44-generic` beobachteten Live-Befunde (`XDR.RANSOM_RENAME_STORM`-Self-DoS gegen `systemd`-Kerndienste und Hosting-Panel-Maintenance-Prozesse, fehlende Auto-Promotion nach reinem Kernel-Update-Reboot, `PID 0` / `XDR.BPF_LINK_TAMPER`-Fehlalarmlawine) und ergänzt einen passiven L7-Inline-Upstream-Watchdog, Read-only-Panel-Preflight, Titan-Exec-Reason-Labels sowie XDP-/TC-Pre-Conntrack-Mitigation für `CVE-2026-139281`. Alle `6.4.0`/`6.4.1`-Features (PQC, A/B-Updater, Compliance-Readiness, `AP E`/`F`) bleiben unverändert enthalten. Technisches Incident-Dossier: [`docs/V6.4.1-RANSOM-SYSTEMD-IPV6-INCIDENT.md`](docs/V6.4.1-RANSOM-SYSTEMD-IPV6-INCIDENT.md).

### Hosting-Panel-Kompatibilität, L7-Watchdog & Titan-Diagnose (`AP1`–`AP5`, `2026-12-09`)
- **AP1 — Panel-/Web-/DB-Binaries im Exec-Inode-Gate (`rust/gedefense-core/src/exec_inode.rs`, `exec_inode/policy.rs`):** `POOL_SERVICE_PATHS` um exakte Paketpfade für aaPanel (`webserver/sbin/webserver`, `redis/src/redis-server`, `memcached/bin/memcached`, `pure-ftpd/sbin/pure-ftpd`), Plesk, cPanel/EA4, DirectAdmin, KeyHelp, OpenLiteSpeed/CyberPanel und Sury erweitert. Ausschließliche Registrierung als `EXEC_INODE_ALLOW_RANSOM_POOL_META` (kein `ALLOW_CRED_READ`, kein `SYSTEM_RANSOM_PATHS`, keine Globs/Webroots); `RESOLVE_NO_SYMLINKS` bleibt strikt aktiv (`ELOOP`-Skips werden als `symlink skipped (no symlink trust)` geloggt).
- **AP2 — Verifizierte Hosting-Panel-Maintenance (`rust/gedefense-core/src/process_tree/{panel_maintenance.rs,maintenance.rs,signals.rs}`, `ransom/watcher.rs`, `control/{xdr_panel_maintenance.go,xdr_maintenance.go,xdr_ransom.go}`):** Dreifachbindung (`euid == 0` + geschlossene Panel-Systemd-Unit wie `btpanel.service` + root-owned, symlink-freie und nicht group-/world-writable Datei/Interpreter-`argv[1]` unter geschlossenen Panel-Roots ohne `wwwroot`/`public_html`/`htdocs`/`vhosts`/`web`) ausschließlich für `XDR.RANSOM_RENAME_STORM`; `XDR.RANSOM_ENTROPY_BURST` und `MEMFD_EXEC` bleiben vollständig aktiv.
- **AP3 — Titan-Exec-Reason-Labels 11–13 (`control/{titan_exec_events.go,xdr_incidents.go}`):** Codes `11` (`UNTRUSTED_PATH`), `12` (`NON_ROOT_OWNER`) und `13` (`WORLD_WRITABLE_PATH`) gemappt (`titanExecReasonMax = 13`; unbekannte Codes bleiben `UNKNOWN`).
- **AP4 — Passiver L7-Inline-Upstream-Watchdog (`control/{l7_upstream_watchdog.go,l7_edge.go,l7_types.go,l7_discovery_linux.go}`):** Bei `InlineEnabled` genau eine bounded Goroutine (`10s` Intervall, `1.5s` Dial-Timeout auf TCP/Unix-Upstream ohne HTTP-/App-Bytes und ohne Auto-Restart); 2-Fehler-Hysterese mit dedupeten `l7.inline_upstream_down`/`l7.inline_upstream_recovered`-Events, sanitisierten Statusfeldern (`inline_upstream_healthy`, `inline_upstream_last_error`, `inline_upstream_down_since`) sowie erweiterter Panel-Discovery (`webserver`, `sw-cp-serverd`, `openlitespeed`, `litespeed`, `lsphp`, `php-fpm8.0..8.6`).
- **AP5 — Read-only Panel-/Service-Preflight (`control/{panel_preflight_linux.go,startup_modules.go}`):** Non-blocking, continuous Startup-Modul `panel_preflight` (`1h`/64-Key-Dedupe) ohne Auto-Fix: erkennt installierte Panel-Roots (`Lstat`), aaPanel-SysV-/Systemd-Doppelstart (`panel.unit_conflict`), `httpd`-Stop-Race ohne Socket-Wait (`O_NOFOLLOW`, `panel.httpd_stop_race`) sowie nicht-root-owned/writable Panel-Binaries im `UNTRUSTED`-Titan-Modus (`panel.titan_untrusted_binary`).

### Security Fixes & Incident Remediation (`2026-12-08`)
- **P0 — `XDR.RANSOM_RENAME_STORM` vs. `systemd`-Infrastruktur (`Self-DoS`-Fix, 3 unabhängige Schichten ohne `comm`-Bypass):**
  - Verhindert falsche `SIGSTOP`/`SIGKILL`-Eskalationen gegen `systemd-networkd`, `systemd-udevd`, `systemd-journald`, `systemd-resolved`, `systemd-timesyncd` und `systemd-logind`, wenn `/proc/<pid>/exe` unter `fs.suid_dumpable=0` ohne `CAP_SYS_PTRACE` unlesbar ist (`Self-DoS` inkl. DHCPv4-Lease-Verlust behoben).
  - *Schicht 1 (Kernel / eBPF):* Exakte Paketpfade in `SYSTEM_SERVICE_RENAME_PATHS` (`rust/gedefense-core/src/exec_inode.rs`, `exec_inode/policy.rs`, inkl. `/usr/bin/udevadm`) werden mit `EXEC_INODE_ALLOW_RANSOM_POOL_META` registriert (unterdrückt nur das Rename-/Unlink-Metadatensignal; `XDR.RANSOM_ENTROPY_BURST` bleibt voll aktiv).
  - *Schicht 2 (Rust Core):* `rust/gedefense-core/src/process_tree/systemd_services.rs` & `maintenance.rs` (`CORE_SYSTEMD_INFRASTRUCTURE_UNITS`) verifizieren ausschließlich kernel-eigene Cgroup-v2-Pfade (`/system.slice/<exact-unit>`) plus unit-spezifische `eUID` (`0` bzw. Systemkonto `< 1000`, nie Login-UID `>= 1000`); `comm` ist explizit kein Schutzinput. `ransom/watcher.rs`, `process_tree/signals.rs` und `process_control.rs::objective_kill_evidence_for_root` (`rename_storm_evidence`) blockieren Rename-Storm-Freeze/-Kill auch gegen den `/proc/<pid>/stat`-Fallback; `XDR.RANSOM_ENTROPY_BURST` und `MEMFD_EXEC` bleiben vollständig aktiv.
  - *Schicht 3 (Go Control Plane):* `control/xdr_systemd_services.go`, `control/xdr_maintenance.go` (`readMaintenanceCgroupPath`) und `control/xdr_ransom.go` (`ransomMaintenanceExempt`) prüfen dieselbe Cgroup-/eUID-Identität fail-closed ausschließlich für `RansomReasonRenameStorm`. Kein `CAP_SYS_PTRACE` ergänzt.
- **P0 — Auto-Recovery nach reinem Kernel-Update-Reboot (`control/startup_auto_ladder.go`, `control/startup_supervisor.go`, `control/main.go`):**
  - `kernelOnlyHostChange` erkennt reine Kernel-Wechsel (Node und Interface gleich und bekannt); `kernelOnlyLadderEligible` verlangt `degraded`, `KernelPolicyState=verified-enforce`, `FailSafeVerified=true`, keine aktiven Blocker/Quarantänen und kein `EmergencyStop`.
  - `runKernelOnlyAutoLadder` durchläuft automatisch `PROMOTE:CANARY` → `PROMOTE:ENFORCE` über die bestehenden `ReleaseController.Readiness/Transition`-Gates (Self-Check vor jeder Stufe, 45-min-Budget, max. ein Versuch pro Host-Fingerprint, Persistierung der neuen Host-Qualifizierung nach Erfolg). Hardware-/VM-Wechsel (Node/Interface) bleiben bewusste manuelle Operator-Entscheidung.
- **P0 — `PID 0` / `XDR.BPF_LINK_TAMPER`-Fehlalarmlawine behoben (`rust/gedefense-core/src/cross_view/{bpf_ids.rs,wire.rs}`):**
  - `scan_object_class` isoliert und zählt einzelne `EPERM`/`EACCES`-Probes (`probes_denied`, `complete`), statt die komplette Programmenumeration abzubrechen.
  - `link_tamper_comparable` und `wire.rs::link_program_tamper` unterdrücken den Link-Tamper-Vergleich bei `!progs_enumerated`, trunkierter/abgelehnter Sicht oder leerem `visible_progs`. Bestehende `CapabilityGap`- und Hidden-Program-Nachweise bleiben unverändert.
- **P1 — IPv6 Pre-Conntrack-Härtung (`CVE-2026-139281`) & `spamhaus-drop-v6`-TUF-Diagnose:**
  - Neuer reiner IPv6-Header-Guard (`rust/gedefense-common/src/ipv6_guard.rs`, eingebunden in `rust/gedefense-ebpf/src/{ipv6_guard.rs,ingress_xdp.rs}`) im XDP- **und** TC-Ingress noch vor `nf_conntrack`: verwirft Fragment-Header (`44`), Extension-Header-Ketten > 4 Hops (`0`/`43`/`60`), `AH`/`ESP`/`Mobility`, unbekannte/trunkierte Header und zählt Drops über neue per-CPU-Counter (`IPV6_GUARD_FRAGMENT_DROPS`, `IPV6_GUARD_EXT_HEADER_DROPS`) in `INGRESS_HEALTH` Felder 5/6 (abwärtskompatibler 3/4/6-Feld-Parser in `control/coreipc_network.go`). `ICMPv6` (`58`) für NDP/PMTU bleibt erlaubt.
  - **`spamhaus-drop-v6` (`control/tuf_guard.go`):** `tuf.diff_budget_exceeded` wurde als legitime >20-%-Prefix-Rotation (ohne S09-Signaturfehler) analysiert; `tufProtectionDiff` zentralisiert die Diff-Zählung und `TestTufGuardSpamhausDropV6ChurnBudget` reproduziert `21/100` (Reject) vs. `20/100` (Accept). Das `20 %`-S09-Anti-Poisoning-Budget bleibt ungeschwächt; operative Abhilfe ist das explizite Re-Signieren einer geprüften Generation.

### Verifikation & Live-Rollout (`2026-12-08`)
- **Lokale Build-, Test- und Audit-Gates (`POINT123_FINAL_EXIT=0` & Release-Build `gedefense-642`):**
  - Rust: `gedefense-common` `113 passed`, `gedefense-core` `335 passed / 0 failed / 5 ignored`, `gedefense-cell-helper` `47 passed / 1 ignored` (inkl. `process_tree_systemd` `3/3`, `rename_storm_evidence` `2/2`, `link_tamper` `1/1`, `ipv6_guard` `5/5`, `rustfmt`), `gedefense-ebpf` Release-Build Exit `0`.
  - Go: volle `control`- und `gateway`-Testsuiten (Unit/Integration/Race, `gofmt`, `go vet`) inkl. `startup_auto_ladder_test.go`, `xdr_maintenance_test.go`, `tuf_guard_test.go` und `TestParseCoreIngressHealth`.
  - Supply-Chain & Audit: `scripts/verify-dist-consistency.sh` (`7` Artefakte kohärent auf `6.4.2`, `VGT4`), `scripts/security-audit.sh` **PASS** (inkl. Systemd-Cgroup-, No-`comm`- und IPv6-Guard-Ankern), kein Source-ELF, reproduzierbares Source-Archiv (`1415` Dateien).
- **Live-Produktionsverifikation (`prod-node.example.com`, Ubuntu Kernel `7.0.0-44-generic`, `ens6`):**
  - Signiertes Upgrade `6.4.1 → 6.4.2` per `VGT_GeDefense_V6_6.4.2_OneClick.run` (`upgrade 6.4.1 -> 6.4.2`, Release-Floor `6.4.2`, autorisiertes FIM-/XDR-Rebaseline ok).
  - Status nach Rollout: `protection.level=full`, `release.phase=enforce`, `kernel_policy_state=verified-enforce`, `fail_safe_verified=true`, `xdr.mode=enforce`, `gaps=[]`, `titan_exec` `applied`/`untrusted`/`require_ctime=true` (`26` Entries), **`link_tampers=0`**, `pins=23`, `link_replace_ok=4`/`fail=0`, `link_pin_ok=6`/`fail=0`, `map_pin_adopt_ok=23`/`fail=0`, `xdr startup baseline check: checked=5 mismatched=0 tampered=0`.
  - Alle GeDefense-Units sowie `systemd-networkd`, `systemd-udevd` und `systemd-journald` `active`; externe Erreichbarkeit `https://prod-node.example.com/` HTTP `200`.

### Ehrlich NOT_TESTED / Betriebshinweise
- Echter Live-Kernel-Update-Reboot auf dem Zielhost (Auto-Ladder-Durchlauf bis `enforce` im realen Boot), echter `apt-daily-upgrade`-Re-Exec-Sturm auf `systemd-networkd`/`udevd`/`journald` unter `fs.suid_dumpable=0`, Live-IPv6-Traffic/NDP bei aktiviertem IPv6 (Produktiv-Host bleibt vorerst auf IPv4 mit `net.ipv6.conf.all.disable_ipv6=1`), Live-`spamhaus-drop-v6`-Fetch/TUF-Re-Sign sowie ein eigener VGT-HardRed-Re-Run für `6.4.2` (letzter HardRed-1.3-Nachweis `94.79 / 100` stammt aus `6.4.0`).

### Version & Artefakte
- `VERSION = 6.4.2`; `gedefense-control`, `gedefense-core`, `gedefense-core-musl`, `gedefense-cell-helper`, `gedefense-updater`, `gedefense-access`, `gedefense-ebpf`, `packaging/arch/PKGBUILD` sowie `integration/astraeaos/contract.json` konsistent auf `6.4.2`.
- Signierte Release-Artefakte in `6.4.2-release-assets`: `VGT_GeDefense_V6_6.4.2_OneClick.run` (`SHA256: 0626832ab930c0e4ce7ffa0d166e5102fbd46e9c1fc32ce7268f9c81f426947d`), `VGT_GeDefense_V6_6.4.2_Source.zip` (`SHA256: c546047e0460a829910c648cf796f2382619e24bd163e82122200e4110fd5c07`), `SHA256SUMS`, `sbom.spdx.json`, `build-provenance.json`, `release-manifest.signed.json`, `release-index.signed.json`.

## 6.4.1 — 2026-12-06 — GeDefense Compliance Readiness, Performance-Hotfix & Security Hardening (NIS2/BSIG/ISO 27001/BSI)

Feature-, Performance-Hotfix- und Security-Hardening-Release auf Basis von `6.4.0`. Neben der EU/DE-Compliance-Readiness (`AP A–D`), der O(1)-Botnet-/Protokollierungs-Entlastung (`AP E`) und den 100-ms-TTFA-Drains mit selektiver Kernel-Prevention (`AP F`) adressiert `6.4.1` die im VGT-Security-Master-Audit (`VGT-AUDIT-20261206-6410`) identifizierten Befunde (`FIND-001`–`FIND-023`) und Angriffsketten (`CHAIN-001`–`CHAIN-005`). Details: [`docs/V6.4.1-RELEASE.md`](docs/V6.4.1-RELEASE.md), Plan: [`docs/V6.4.1-PLAN.md`](docs/V6.4.1-PLAN.md).

### Compliance-Readiness (AP A–D)
- **Live-Control-Mapping:** Statische, deterministische Kataloge ohne Netzwerkabhängigkeit für **NIS2 / § 30 BSIG** (alle 10 Mindestmaßnahmen), **ISO/IEC 27001:2022 Annex A** (17 technische Kontrollen) und **BSI IT-Grundschutz** (4 kompakte Kernbausteine). Ehrliche Live-Statuswerte (`verified | degraded | partial | org_required | unavailable`) mit Begründung und Deep-Link; klare Abgrenzung, dass organisatorische Betreiberpflichten (`ORG_REQUIRED`) verbleiben.
- **§ 32 BSIG / Art. 23 NIS2 Meldehelfer:** Incident-/Case-Watchdog mit 24-h-/72-h-/30-d-Fristen, Overdue-Erkennung und signierter Melde**vorlage** (kein Auto-Versand) inkl. explizitem kanonischem Payload-Envelope (`payload_sha256`, `signature_algorithm`, `public_key_fingerprint`) und Human-Review-Hinweisen.
- **Compliance-API & Prüfer-Dossier (`s.auth`):** `GET /api/v1/compliance/status?framework=…`, `GET /api/v1/compliance/incidents` und `GET /api/v1/compliance/export` (signiertes, secret-freies Dossier) für `RoleObserver`; `POST /api/v1/compliance/incident-report` für `RoleOperator` (Strict-JSON 8 KiB). `/api/v1/status` bleibt kompakt.
- **Dashboard-Compliance-View:** Neue Navigationsansicht mit Scope-Banner, 4 Statuskarten, Framework-Tabs/Filtern, Deep-Links, Meldehelfer und Dossier-Download; CSP-konform ohne fremdes `innerHTML`, 4-Sprachen-i18n-Parität (`DE`/`EN`/`RU`/`zh-CN`) und Contract-Test (`control/compliance_ui_contract_test.go`).

### Performance-, Ressourcen- & Betriebshotfix (`AP E` & `AP F`)
- **O(1)-`KineticStrikeCache` & Batch-Commit (`AP E1/E2`):** Auf 4096 Buckets gedeckelte Strike-Aggregation mit deterministischem Overflow-Bucket; pro Flush genau ein konsolidiertes `kinetic.strike_summary`, `persistPolicy()` nur noch einmal je Batch, `kinetic.block_batch` mit per-Entry fail-closed Rollback sowie genau **ein** aggregiertes `kinetic_containment_batch`-Record pro Tick über `State.RecordEvidenceBatch()` → `EvidenceLedger.AppendBatch()` (ein `Write`/`Sync`/Checkpoint statt pro-IP-Signatursturm; `AP-E-01`).
- **Gzip-Archivierung & kombinierte Retention (`AP E2/E3`):** Versiegelte Archive werden als `evidence.jsonl.gz` / `incident-log.bin.gz` mit Dual-SHA-256-Manifest (`.gz` + Klartext, abwärtskompatibel zu unkomprimierten Alt-Archiven) abgelegt. Konfigurierbare Retention (`archive_max_age_days=30`, `archive_max_bytes=2 GiB` als gemeinsamer Deckel über `archive/` + `xdr-recovery/`, `archive_max_count=24`) mit Untergrenzen, Schutz aktiver Rotations-Marker und Legacy-Cleanup.
- **PQC-SSH-Allowlist (`AP E4`):** Eng begrenzte `ALLOW_CRED_READ`-Ausnahme für root-eigenes, schreibgeschütztes `/opt/openssh-pqc/libexec/sshd-session`, verhindert Credential-Guard-/Name-Mismatch-Fehlalarmflut bei regulären PQC-Admin-Logins ohne Abschwächung des `/etc/shadow`-Schutzes.
- **100-ms-TTFA-Drains (`AP F1`):** Entkoppelte Drain-Intervalle (`100 ms` für `titanExec`, `bpfGuard`, `kernelHooks`; `200 ms` für `crossView`) bei unveränderter 5-s-Status-Cadence.
- **Selektive Kernel-Prevention (`AP F2/F3`):** Trust-Maps `BPF_TRUSTED_LOADERS`, `IO_URING_TRUSTED_INODES` und `IO_URING_UNTRUSTED_TGIDS` für `bpf_prog`- und `io_uring`-Prevention im `enforce`-Modus (`-EPERM` + `sec_crit_emit` / `pidfd`-Containment für untrusted Drop-Root-/Shell-Lineage); `observe` bleibt non-blocking. Inode-Trust-Liste umfasst alle tolerierten System-/Container-Daemons (`dockerd`/`docker`, `podman`, `containerd`, `runc`, `falco`, `tetragon`, `bpftool`, `cilium`, `perf`, `bpftrace`, `systemd-*`, `nft`/`iptables`/`xtables`; `AP-F-02`), Dev-Toolchains bleiben untrusted. `kernel.unprivileged_bpf_disabled=1` in EDR/Hardened-Max-Profilen.
- **L7 Fastpass & Findings-API (`FIND-009` + Review-Fix):** `l7PatternDetector` einmalig vorab kompiliert statt Neukompilierung aller 25 Regex-Regeln pro >=64-KiB-Request; `/api/v1/l7/findings` iteriert jetzt korrekt newest-first über `State.Snapshot().Incidents` statt versehentlicher Doppel-Umkehrung auf älteste Ringbuffer-Einträge (`server_handlers_defense.go`).

### Security Fixes & Architecture Hardening (`VGT-AUDIT-20261206-6410` + Review-Fixes)

#### Kernel, eBPF, Parser-Cells & XDR-Containment
- **Parser-Cell `cgroup v2` & Layer-Attachment (`FIND-001` / `CHAIN-001`, CRITICAL):** Parser-Prozesse starten direkt in der isolierten Ziel-cgroup (`CLONE_INTO_CGROUP` / Pre-Fork-Sync) mit vor `execve` wirksamen L2–L4-eBPF-Schichten (`CELL_LSM_POLICIES`, `CELL_EGRESS_MODE`, `TITAN_EXEC_MODE`), `cgroup v2`-Limits und funktionsfähigem `CELL_FREEZE`.
- **`socket_create`-LSM-Slot & `AF_RDS`-Fix (`AP-F-01`, `FIND-020`):** `gedefense_lsm_io_uring_socket_create` liest das korrekte Trailing-LSM-Verdikt `ctx.arg(4)` statt Socket-`type` (`ctx.arg(1)`), abgesichert durch statisches Audit-Gate in `scripts/audit/04_lsm_and_kernel_contracts.sh`; globaler RDS-Block in `cell_lsm.rs` prüft `family == AF_RDS` statt `IPPROTO_RDS`.
- **`io_uring`- & `bpf_guard`-Tracking gehärtet (`FIND-004`, `FIND-005`):** Task-gebundenes/Exit-bereinigtes Tracking für `io_uring`-Denials und `BPF_GUARD_HELPER_BITMAP` verhindert `fork()`-/LRU-Bypässe sowie stilles PID-Reuse-`-EPERM` auf unbeteiligte Systemprozesse; Wire-Contract zwischen `gedefense_bpf_prog_guard` und `decode_bpf_guard_event` angeglichen (keine verworfenen `DENIED`/`OBSERVED`-Records mit `helper_mask`), kumulativer `rejected`-Drain-Flag durch Delta-Prüfung ersetzt.
- **Anti-Immunität & Detection-Evasion gehärtet (`FIND-003`, `FIND-012`, `CHAIN-004`):** `protected_comm_or_exe` (`XDR_KILL`/`XDR_STOP`/`XDR_KILL_TREE`/`XDR_GROUP_STOP`) vertraut keinem fälschbaren `prctl(PR_SET_NAME)`-`comm` oder ungeankerten Substring mehr (Root-Prüfung vor Child-Kill-Loop); `recordCrossViewRawTap` prüft verdächtige/gelöschte Exec-Pfade **vor** einer Tolerierung; `maintenanceScriptVerified` (Go + Rust) prüft enge System-Skript-Roots und verifizierte Maintenance-Unit-cgroup statt blind auf `/proc/<pid>/cmdline` `argv[1]`.
- **Execution-, Containment- & Policy-Grenzen (`FIND-011`, `FIND-018`, `FIND-019`):** `TITAN_EXEC_MODE_UNTRUSTED` prüft `mmap(PROT_EXEC)`-Inodes, Pfadnormalisierung und 4-Ebenen-Vorfahren ab `d_parent`; `pidfd`-/`XDR_KILL_TREE`-Containment re-verifiziert `starttime` gegen PID-Reuse-Races; `quarantineRemote` prüft Management-Allowlist + `EmergencyStop` (Kinetic schützt volles `127.0.0.0/8` + `::1/128`); `/home` aus Built-in-`PermitV1`-Profilen entfernt; `bpfGuardEventTolerated` unterdrückt kein `HELPER_RISK` über breite `/usr/bin/*`/Parent-Comms.

#### Gateway, Auth, Sessions, HTTP-API & L7 WAF
- **Session-Rotation ohne TOCTOU-Kloning (`FIND-006` / `CHAIN-003`):** `POST /gateway/session/rotate` arbeitet atomar unter Lock direkt auf dem aktiven Registry-Eintrag, lehnt bereits widerrufene Sessions ab (`logout`/`revoke-all` nicht mehr überlebbar) und erzwingt `maxGatewaySessions`.
- **Observer-GET-Deduplizierung & Lock-Schutz (`FIND-007`, `FIND-017`):** `GET /api/v1/compliance/export` dedupliziert stabil (`compliance.exported`) und `GET /api/v1/witness/export` nutzt einen 60-s-Cooldown gegen ungebremste Observer-Ledger-Mutationen; `GET /api/v1/evidence/verify` über `TryLock`/Cooldown entkoppelt, sodass `l.mu.Lock()` keine Operator-Mutationen blockiert.
- **RBAC-, Rollback-, L7- & Feed-Härtung (`FIND-009`, `FIND-010`, `FIND-017`, `FIND-021`, `FIND-023`):** `POST /api/v1/settings/rollback` erzwingt jetzt dieselben `Enforce`/`Canary`-`importGuards` wie `Update`/`Import`; L7 Fastpass behebt UTF-8-Case-Folding-Slice-Bounds-Panic und ergänzt Fenster-Checks; `parseThreatToken` & `tufGlobalAllowReason` blockieren Supernets/`/1`-Splits mit Überlappung auf Loopback/Private/IMDS; `%2F`-Path-Desync zwischen Go `ServeMux` und `criticalManagementAction`/`gatewayCriticalRoute` über `EscapedPath()` geschlossen; Chunked-GET-Body-Prüfung im `edgeproxy`, Raw-Error-Redaction (`lpe_guard`) und `MSG_CMSG_CLOEXEC` im Parser-Cells-Client (`FIND-022`) nachgezogen.

#### Updater, Evidence-Ledger, Systemd-Privilegientrennung & Supply Chain
- **Privilege-Boundary & Symlink-/TOCTOU-Schutz (`FIND-002`, `FIND-016` / `CHAIN-002`):** Root-Hilfsbinary `gedefense-access-secret-copy` in `gedefense-access.service.in`, `package-artifacts.sh`, `oneclick-source-bootstrap-header.sh` und `oneclick-installer-header.sh` verdrahtet (`O_NOFOLLOW`/Symlink-Refusal); `ensure_dir`/`chown` in `gedefense-provision` symlinksicher (`chown -h`); `gedefense-updater` nutzt kanonische `EvalSymlinks`/`O_NOFOLLOW`-Prüfungen auf `stagedDir` und legt unnötige Capabilities (`CAP_SYS_ADMIN`/`SETUID`/`SETGID`) ab.
- **Produktiver A/B-Upload & PQC-Cutover (`FIND-008`, `FIND-015` / `CHAIN-005`):** `/api/v1/updates/upload` vom 1-MiB-Body-Limit und 30-s-Gateway-ReadTimeout ausgenommen, `ensureUpdateDirs` akzeptiert produktives `root:gedefense 0770` auf `staged`/`rejected`, Upload/Reject in `criticalManagementAction` registriert, FD-Leak in `moveIntoPlace` behoben; `verifyReleaseManifestWithKeys` unterstützt A/B-PQC-Sidecars (`GEDEFENSE_PQC_LEGACY_VERIFY=0` Deadlock behoben) und erzwingt verifizierte Versions-Monotonie (`verifiedUpdateWindowVersion`).
- **Evidence-Crash- & Decompression-Sicherheit (`FIND-013`, `FIND-014`):** `EvidenceLedger` erholt nach Absturz auch Multi-Record-`AppendBatch`-Tails (`>1` Record) sauber statt permanenter Quarantäne; `verifyArchivedRecoveryFile` begrenzt Dekompression per `io.LimitReader` (Gzip-Bomb-Schutz) und prüft Symlinks vor dem Öffnen (`O_NOFOLLOW`).
- **Build-/Packaging-/Crypto-Hygiene (`FIND-020`, `FIND-022`, `FIND-023`, Review-Hygiene):** Source-Bootstrap übergibt aktive Release-Key-Pins auch für `gedefense-updater` per `-ldflags`; Installer-Header & `PKGBUILD` auf `6.4.1` synchronisiert; versehentliches Source-Binary `gateway/gedefense-access` entfernt und durch `\x7fELF`-Audit-Gate dauerhaft verboten; temporäre Schlüsselkopien im Speicher genullt.

### Version & Artefakte
- `VERSION = 6.4.1`; `gedefense-control` / `gedefense-core` / `gedefense-core-musl` / `gedefense-cell-helper` / `gedefense-updater` / `gedefense-access` / `gedefense-ebpf` sowie `integration/astraeaos/contract.json` konsistent auf `6.4.1`; `VGT_GeDefense_V6_6.4.1_OneClick.run` & A/B-Bundle `VGT_GeDefense_V6_6.4.1_AB-Update.tar.gz` (Signatur mit dem **offline** VGT-Release-Key; privater Key nicht im Repo).

## 6.4.0 — 2026-12-03 — GeDefense Vasili Edition (CE · Post-Quantum-Kryptografie & nativer A/B-Offline-Updater)

Feature-Release (Track B des Masterplans) auf Basis von `6.3.2`. Enthält die Post-Quantum-/Hash-Kryptomigration (`AP 5`) und den nativen, serverlosen A/B-Offline-Updater (`AP 6`). Track A (`AP 1`–`AP 4`) ist in `6.3.2` enthalten und bleibt unverändert wirksam.

### Post-Quantum- & Hash-Kryptomigration (`AP 5`)
- **PQC-Bausteine (`control/pqc/`, `control/pqc/slhdsa/`):** Natives `crypto/mldsa` (FIPS 204, `MLDSA87`, `Options{Context}`) für Laufzeitsignaturen; eigene reine Go-Stdlib-Implementierung von **SLH-DSA-SHAKE-256s (FIPS 205)** inkl. WOTS+/FORS/Hypertree, verifiziert gegen **NIST-ACVP-KAT-Vektoren** (KeyGen/SigGen/SigVer, byte-exakt); **KMAC256 (NIST SP 800-185)** über `crypto/sha3.NewCSHAKE256` exakt nach Spezifikation; strikter **Hybrid-Dual-Signatur-Envelope** (ML-DSA-87 **und** SLH-DSA, beide Pflicht, kein Teil-Erfolg) mit versionierten V2-Schlüsseldomänen. Keine externen Go-Module (nur Go-1.27-Stdlib).
- **Core-IPC (`VGT3/HMAC-SHA-256` → `VGT4/HMAC-SHA-512`):** Request-/Response-MAC mit neuer Domänen-Trennung `VGT-GEDEFENSE-IPC-V2`, volles 512-Bit-Digest, strikte Tag-/Längen-Parser, kein SHA-256-Fallback, klare Mismatch-Fehler bei gemischten Core-/Control-Versionen; Cross-Language-Testvektoren Go↔Rust byte-identisch, Replay-/Nonce-/`SO_PEERCRED`-Bindung unverändert.
- **Laufzeit-Signaturen auf ML-DSA-87 (V2, dual-verify):** Policy-Snapshots, Evidence-Ledger-Records (Ketten-/Head-/Rotations-/Crash-Semantik unverändert, kein History-Rewrite), Forensics-Exporte, PermitV1 (signiertes `signature_scheme`, Invariante „niemals AUTHORIZED unsigniert" bleibt), Witness-/Boot-Sites dokumentiert zurückgestellt (V1-Ed25519 bleibt dort). Dual-Verify-Fenster per `GEDEFENSE_PQC_LEGACY_VERIFY` (Default an), V2-Artefakt nie per Ed25519 akzeptierbar, Fenster-Schließen fail-closed.
- **Root-of-Trust/Offline (Hybrid ML-DSA-87 + SLH-DSA):** Release-/Installer-Manifeste, TUF-Root/Feed-Envelope und GeoIP-Sidecars mit Hybrid-Envelope + **gepinnter Key-Registry** (`active`/`overlap`/`retired`, Rotation/Overlap, Retired-Reject); neue Offline-CLI `vgt-release-sign` (keygen/sign/verify, deterministisch, 0600/0644-Prüfungen); Python-Release-Tools rufen das Go-Werkzeug per `subprocess` (Argumentliste, Timeout) auf statt Eigenkrypto zu implementieren.
- **MAC-/KDF-Härtung:** Storage-KDF von HMAC-SHA-256 auf **KMAC256** (Envelope-Schema `vgt-gedefense-aes256gcm-v2`, v1-Dual-Read); Behavior-Profil-MAC auf **HMAC-SHA-512 V2**; Deception-Canary-Domänen auf V2/KMAC256-Master-Key; Permit-Store-/Review-Queue-/Settings-/Mitigation-/Parser-Cells-MACs versioniert migriert bzw. dokumentiert zurückgestellt. Verbleibende SHA-256-Nutzung ist auf nicht schlüsselgebundene Content-/Chain-Digests begrenzt (`docs/MAC-AND-KDF-MIGRATION.md`).

### Nativer, serverloser A/B-Offline-Updater (`AP 6`)
- **Updater-Sicherheitskern (`control/internal/updater/`):** Strikte Bundle-Spezifikation (Allowlist, Größen-/Datei-/Ratio-Limits), Manifest-/SHA-256-/Anti-Rollback-Verifikation (Legacy-Ed25519 im Dual-Verify-Fenster, **produktiv verdrahteter** Produktions-Hybrid-Verifier mit echtem SLH-DSA: sobald die gepinnte Registry `GEDEFENSE_PQC_ROOT_KEYS` konfiguriert ist, erzwingen Worker und Control-Preverify `RequireHybrid=true`; ohne Registry bleibt Legacy nur im offenen `GEDEFENSE_PQC_LEGACY_VERIFY`-Fenster zulässig, ein geschlossenes Fenster ohne Registry ist fail-closed), sicheres tar.gz-/Verzeichnis-Entpacken (Path-Traversal-/Symlink-/Bomben-Schutz), atomare A/B-Slot-Verwaltung (`releases/<version>`, `current`, `previous`, Symlink-Swap/Rollback), Dead-Man's-Switch-Health-Gate (45–60 s, ≥2 grüne Polls, Auto-Rollback, nie Fail-open), Update-Window-Marker.
- **Privilegierter Worker (`control/cmd/gedefense-updater/`):** oneshot-Worker mit `--apply/--status/--rollback/--cleanup-staging`, definierten Exitcodes, Preflight-Suite (ELF/ABI/`NEEDED`, Kandidaten-`--preflight`, optionaler eBPF-Load-Probe mit ehrlichem CAP_BPF-SKIP), Loopback-only-Health-Poll, Auditzeilen; gehärtete `gedefense-updater.service`/`.path`-Units (systemd-analyze verify).
- **Frontend-/API-Upload (`gateway/update_upload.go`, `control/update_staging.go`):** Upload nur mit Session + Critical-Role + Argon2id-Step-Up, Streaming mit 1-GiB-Stream-Cap, Gzip-/Format-/Namens-Gate, Control-Plane-Vorverifikation in eigenem Staging-Root (schreibt **nie** nach `/opt/vgt/gedefense`), atomare Job-Datei für den Worker, Status-/Reject-Endpunkte, Idempotenz/Konflikt-Semantik, Race-Tests.
- **Update-Koordination:** Update-Window öffnen/schließen nur mit verifiziertem signiertem Manifest, `finalize` re-baselined FIM/Titan autorisiert im bestehenden Scope (idempotent), XDR-Selfguard blockiert das eigene Update nicht; Statusfelder additiv (`update_window`, `slots`, `last_update_result`). Paket-/Installer-Integration (PKGBUILD, OneClick, Source-Bootstrap, Uninstall) inkl. fixes für Staging-/Queue-Ownership.
- **Kernel-Schutz-Kontinuität (`AP 6.4`):** XDP-/LSM-/cgroup-Link-Pins in `/sys/fs/bpf/gedefense`, Adopt/`BPF_LINK_UPDATE` statt Detach beim Core-Neustart, Map-Pin-Neustart-Härtung, ehrliche Handoff-Statusfelder (`docs/LINK-PIN-HANDOFF.md`).

### Audit-Remediation (unabhängige Gegenprüfung, 2026-12-03)
- **FIND-NEW-01 — Updater-Version/dist:** `gedefense-updater` meldete `6.3.2`; jetzt baut das `Makefile` mit `-X main.version=$(VERSION)` aus der zentralen `VERSION` (Quell-Default `6.4.0`). Neues fail-closed `scripts/verify-dist-consistency.sh` prüft alle 7 dist-Artefakte (Versionen, ELF, statischer musl-Core, VGT4-Domain, Freshness) und `make updater`; als Pflichtschritt in `run_release_tests.sh`/`package-artifacts.sh`.
- **CHAIN-002 — kein VGT3/VGT4-Mix in `dist/`:** `dist/` wurde vollständig auf 6.4.0/VGT4 neu gebaut (Go + Rust + eBPF + musl-Core + cell-helper); das dist-Gate verhindert künftig gemischte Stände.
- **FIND-NEW-03 — Updater im signierten Release-Vertrag:** `gedefense-updater` ist jetzt in `RELEASE_STAGE`, SBOM, Provenance, signiertem Manifest (6 Binär-Artefakte + 2 Pflicht-Metadaten), Assets und Verify-/Publish-Listen enthalten; Template-/Release-Tests decken den erweiterten Contract ab.
- **FIND-NEW-04 — Toolchain-Gate/SCA:** `verify-release-toolchains.sh` ermittelt die Go-Version modulbewusst (gepinnte Toolchain 1.27.4) und prüft den Modul-`toolchain`-Pin; `--require-security-floor` Exit 0. Neues `scripts/security-sca.sh`; `govulncheck` läuft real und meldet keine erreichbaren Schwachstellen für `control`/`gateway`, `cargo-audit` ist in dieser Umgebung ehrlich `BLOCKED` (CI-Voraussetzung).
- **FIND-NEW-02/05 — Mail-/Panel-Härtung & Wartungskette:** siehe `6.3.2`/Track A — die Fixes sind in 6.4.0 enthalten (Dovecot/`mail_crypt` FULL im Inode-Gate, Mail-Pool-Isolation, `advanced.allow_processes`-Live-Sync, Shebang-`exe`-Härtung). Details: `docs/V6.4.0-AUDIT-REMEDIATION.md`.
- **Grenzen unverändert ehrlich:** Live-Hardware-/Zielhost-Gates (Dovecot-Live, BPF_LINK_UPDATE, Crash-Swap, systemd-Boot, TPM, 1-GiB-Upload, Flottenrotation) bleiben `NOT_TESTED`; echter Packaging-Lauf mit Release-Keys ist Operator-Aufgabe.

### Release-Key-Management, Build-Pinning & A/B-Updater-Polish (Runde 3, 2026-12-03)
- **Deterministische Release-Key-Ableitung (`AP 27`, Python + Go):** Neuer Subcommand `derive-release-key` in `scripts/release-tool.py` und `control/cmd/vgt-release-sign` (neues `control/internal/releasekey/`): `IKM = scrypt(master_secret, salt=SHA-512(DOMAIN||"scrypt-salt-v1"), N=2^15, r=8, p=1, dkLen=64)` und `HKDF-SHA-512` mit Domain `VGT-RELEASE-ROOT-KEY-DERIVE-V1\n` + Purpose + `u32be(index)` für Ed25519 (32B), ML-DSA-87 (32B) und SLH-DSA-SHAKE-256s (128B). Python/Go erzeugen für dieselbe Test-Passphrase/Index **denselben Public Key** (Cross-Language-Fixtures), private Seeds nur bei explizitem `--out-private` (0600, atomar); Public Key/Key-ID/SHA-256 und `--emit-pin` sind die normale Ausgabe. Go-scrypt ist eine eigene RFC-7914-Implementierung mit offiziellen KAT-Vektoren. Doku: `docs/security/RELEASE-KEYS.md` (Seed statt Key-Sprawl, Recovery, Rotation).
- **Compile-time Key-Pinning (`-ldflags`) & Overlap-Rotation:** `PinnedReleasePublicKeyHex` ist jetzt `var` (Default-Anker unverändert) + neues `PinnedReleaseOverlapPublicKeyHex`; ungültige Pins/Overlap (nicht 32B, Overlap==Active) sind `ErrConfig`, niemals stiller Fallback. `ProductionConfig()`/Updater/Control-Preverify akzeptieren bei gesetztem Overlap **active ODER overlap**; explizite Testkonfigs bleiben single-key. `Makefile`/`package-artifacts.sh` normalisieren `RELEASE_SIGNING_PUBLIC_KEY`/`RELEASE_SIGNING_OVERLAP_PUBLIC_KEY` (64-hex/Base64/Datei) über `scripts/release-public-key-hex.sh` und injizieren den Pin **synchron** in `dist/gedefense-control` und `dist/gedefense-updater`; Build bricht bei ungültigen Pins fail-closed ab. Diagnose: `--release-key-fingerprint` (nur Fingerprints) in beiden Binaries, neues read-only `gedefense-updater --verify-bundle PATH`; `scripts/verify-dist-consistency.sh` vergleicht beide Fingerprints und die Env-Pin-Herkunft.
- **Zwei Live-Funde vom Zielhost behoben:** (1) `activate_release()` startet `gedefense-updater.path` nach `daemon-reload`/`enable` explizit, prüft `is-active` mit bounded Retry und warnt non-fatal inkl. `journalctl`-Hinweis (Unit bleibt nach OneClick nicht mehr bis zum Reboot inactive). (2) Slots-Status-Ursache real reproduziert: Ein archiviertes Vorrelease (`releases/<ver>.preupgrade.<stamp>`) als `previous`-Ziel ließ `updater.Current()` fail-closed beide Slots verwerfen; der Installer setzt `previous` nur noch auf echte `<releases>/<version>`-Verzeichnisse (neuer Guard), schreibt zusätzlich `<release>/VERSION` vor `SHA256SUMS` (Legacy `share/VERSION` bleibt), und `readOnlySlotVersionsAt()` nutzt `updater.DefaultRootDir`; die strikte Symlink-/Escape-Härtung von `Current()` bleibt unverändert. Doku: `docs/UPDATER-UPLOAD.md` §6.
- **Verifikation (Lead-Integration):** deterministische Ableitung Python↔Go identisch (Test-Passphrase, Public Key `66fab403…`), gepinnte Builds mit identischem Fingerprint (`ce4661c1…`), gültiges A/B-Bundle `--verify-bundle` **PASS**, falscher Seed **REJECT** (Exit 3: „does not match any pinned release anchor"), Default-Anker-Build lehnt abgeleiteten Key-Bundle ab, Overlap-Rotation akzeptiert Alt-Key-Bundle, ungültige Pin-/Overlap-Env brechen den Build mit Exit 2 ab. Details/Exitcodes: `docs/V6.4.0-VERIFICATION.md` §9.

### AP-0 bpffs-Pinning, Link-Pin-Handoff & Pin-Selfhealing (Runde 4, 2026-12-04)
- **Root Cause behoben — Linux-bpffs verbietet Punkte in Pin-Dateinamen:** Map-Pin-Temps hießen `.NAME.tmp` (2 Punkte), Link-Temps `xdp-ens6.tmp.<pid>`; auf echtem bpffs liefert das `EPERM`, wodurch ab dem 2. Core-Start alle 23 Map-Pins (`map_pin_adopt_fail=23`) und alle Link-Pins (`link_pin_fail=4`) scheiterten und das Dashboard dauerhaft `bpffs=false · pins=false` meldete. Jetzt: Map-Temps `NAME__tmp`; Link-Temps `...-scope__tmp_<pid>`; Legacy-`.tmp`-Altlasten werden nur regulär/nicht-Symlink defensiv bereinigt; `valid_pin_component()` verbietet `.`/`/`/NUL/`..`/Überlänge für `CRITICAL_MAPS` und aufgelöste Chameleon-Namen; ein **injektiver Scope-Encoder** (`a-z0-9-` unverändert, `_`→`__`, `.`→`_d_`, sonst `_xHH`) hält auch `eth0.10`/VLAN-Interfaces und LSM-Hooks punktfrei (XDP/LSM-Cell/Titan-LSM-Cgroup-Pfadhelfer); PING-Suffix-Format bleibt unverändert.
- **Echtes, fail-closed Pin-Selfhealing (`self_defense/heal.rs`, retained Handles):** Für **alle** verfügbaren `CRITICAL_MAPS` werden unabhängige Map-Handles via FD-Duplikation (`MapData::from_fd`, kein `unsafe`) gehalten — auch wenn der erste Pin fehlschlug. `poll()` prüft rate-limitiert (30 s Cooldown) erneut `prepare_pin_root` (statfs `BPF_FS_MAGIC`, Symlink-/Dir-Härtung) und heilt `PinState::Missing` über die retained Handles; Event-Reihenfolge bleibt **Evidence-first** (`KIND_BPFFS_UNAVAILABLE`/`KIND_PIN_MISSING`, dann `KIND_PIN_RESTORED`). **`PinState::Replaced` (Symlink/Dir/fremde dev/ino) wird niemals gelöscht/überpinnt** und bleibt Tamper-Evidence. Boot-Mount-Race ist heilbar: bei initial nicht nutzbarem bpffs werden Handles + Manifest-Einträge (`Missing`) registriert und später gepinnt.
- **Ehrliche Status-Rückkehr nach Recovery:** Der `+map-pins:`-PING-Token wird jetzt **bei jedem PING dynamisch** aus dem aktuellen SelfDefenseCore-Zustand komponiert (`poller.rs::compose_ping_mode`, stale Segmente ersetzt, bounded) statt beim Start eingefroren; `SELF_GUARD_STATUS` meldet `missing`/`replaced` als **aktuelle** Manifest-Zählung statt kumulativ, während die historische `XDR.SELF_TAMPER`-Event-/Queue-Historie vollständig erhalten bleibt. Damit kann das Dashboard nach erfolgreicher Heilung ehrlich wieder `bpffs_ok=true · pins_ok=true · active` melden — ohne Evidenz zu löschen.
- **`gedefense-core.service` FD-Limit:** `LimitNOFILE=65536` (Live: Soft-Limit 1024 bei ~350 offenen FDs ⇒ `Too many open files` im on-write-Sensor); statisch gepinnt in `install-smoke`, Installer-Template-Gate und Security-Audit-Anker, `systemd-analyze verify` grün.
- **Unabhängige Verifikation:** neues Review-Dossier `docs/V6.4.0-PINNING-HEALING-REVIEW.md` + echter bpffs-Kernel-Nachweis über `scripts/tests/bpffs_pin_name_probe.{c,sh}` (WSL-root): `pin-dotted-name` → `EPERM` (errno 1), punktfreier Temp-Pin + canonical + `rename-over-existing-pin` → `rc=0`, `BPF_OBJ_GET`/Unlink/Repin-FD → `rc=0`; als Nicht-root SKIP (Exit 77). Die zwei vom Verifier gefundenen HIGH-Restlücken (frozen PING-Token, kumulative Unhealthy-Zähler) sowie das Boot-Mount-Race sind behoben und im Dossier als Fix dokumentiert.
- **Ehrlich NOT_TESTED:** Live-Zielhost-Restart mit echtem bpffs/23 Map-Pins + XDP/LSM-Heilung, Live-IPC-Roundtrip des dynamischen PING, echter Fanotify-FD-Druck; Kernel-Versionen ohne `rename`-Overwrite auf bpffs nutzen weiterhin den dokumentierten Fallback.

### Betrieb, Migration & Grenzen
- **Kein gemischter Betrieb:** VGT4-Core und VGT4-Control müssen gemeinsam aktualisiert werden; V2-Artefakte (Policy/Evidence/Forensics/Permit/Manifeste/GeoIP) sind für ältere Binaries strikt unbekannt. Vor dem Upgrade Backups von Stores, Storage-Key und `.mldsa87`-Anchors anlegen; Rollback nur mit Backup (siehe `docs/operations/MIGRATION-NOTES.md`).
- **Dual-Verify-Fenster:** `GEDEFENSE_PQC_LEGACY_VERIFY`/`GEDEFENSE_MAC_LEGACY_VERIFY` bleiben bis nach vollständigem Rollout offen; danach fail-closed für V1-Artefakte.
- **NOT_TESTED (Real-Host):** Live-Upgrade/Rollback-Rehearsal, echtes eBPF-Link-Pin-Handoff (kein CAP_BPF in CI), 1-GiB-Upload, echte systemd-Boot-/AIDE-/apt-Ketten, TPM-Live-Attestierung, PQC-Schlüsselrotation über einen Full-Rollout. Diese Gates bleiben Operator-/Zielhost-Abnahme.
- **Artifacts:** `VGT_GeDefense_V6_6.4.0_*`, `GeDefense-6.4.0-*`.

## 6.3.2 — 2026-12-03 — GeDefense Vasili Edition (CE · Stabilität, False-Positive-Fix, RAM-Hygiene)

Stabilitäts- und False-Positive-Release auf Basis der Live-Analyse von `6.3.0`/`6.3.1`. Fokus: **kein Abbruch von Systemwartung mehr**, **keine Event-Lawine mehr** und **ehrliche Operations-Zustände**. Der im Plan als Track B geführte PQC-/A/B-Updater-Teil (`AP 5`/`AP 6`) ist in dieser Version noch nicht enthalten; er wird als eigene Feature-Version geführt.

### Ransomware-Sensor: Wartungs- & Upgrade-Schutz ohne Sicherheitsverlust (`AP 1`)
- **Dedizierte Wartungs-Rename-Ausnahme (`rust/gedefense-core/src/ransom/{policy,core,watcher}.rs`):** `MAINTENANCE_RENAME_COMMS` (`apt`, `apt-get`, `apt-helper`, `apt.systemd.daily`, `unattended-upgrade`, `dpkg`, `dpkg-trigger`, `dpkg-divert`, `dpkg-statoverride`, `dpkg-preconfigure`, `mandb`, `man-db`, `logrotate`, `rsyslog-rotate`, `ldconfig`, `ldconfig.real`, `update-alternatives`, `depmod`, `update-initramfs`, `mkinitramfs`, `systemd-hwdb`, `fc-cache`, `glib-compile-schemas`) sind nur noch von `RANSOM_RENAME_STORM` ausgenommen (`RANSOM_TRUST_POOL_METADATA`). **`RANSOM_ENTROPY_BURST` bleibt für diese Programme aktiv.** Die Exec-Inode-Tier-Zuordnung (`MAINTENANCE_RENAME_PATHS`, `EXEC_INODE_ALLOW_RANSOM_POOL_META`) ist konsistent; die Entropie-Erkennung kann damit nicht mehr über einen vertrauten Wartungs-Prozessnamen umgangen werden.
- **Verifizierte Wartungs-Vorfahrenkette statt nur gleicher Prozessgruppe (`rust/gedefense-core/src/process_tree/maintenance.rs`, neu; `ransom/watcher.rs`, `process_tree/signals.rs`):** Subprozesse aus Postinst-/Upgrade-Skripten (`sh`, `rm`, `mv`) werden nicht mehr eingefroren, wenn ihre Vorfahrenkette zu einem verifizierten Root-Wartungsprozess führt: effektive UID 0, Task-Name aus geschlossener Liste, reales `/proc/<pid>/exe` unter `/usr|/bin|/sbin|/lib*` (root-owned, nicht gruppen-/welt-schreibbar), Shebang-Interpreter über root-eigene unveränderliche `/usr/...`-Skriptpfade aus `/proc/<pid>/cmdline`, oder Zugehörigkeit zu einer gepackten systemd-Wartungseinheit (`apt-daily[-upgrade].service`, `unattended-upgrades.service`, `logrotate.service`, `man-db.service`). Ein durch sein eigenes Upgrade ersetztes Paketmanager-Binary (`(deleted)`) bleibt für Root-Wartungs-Tasknamen toleriert. Die Prüfung ist bounded (32 Vorfahren, 4 KiB/Proc-Datei) und fail-closed (`Err` = keine Ausnahme). Das Rust-Kern-Kill-Broker (`XDR_KILL_TREE`) verweigert zusätzlich jede verifizierte Wartungskette als Defense-in-Depth.
- **Go-Eskalations-Gate (`control/xdr_maintenance.go`, neu; `control/xdr_ransom.go`):** Vor jedem `XDR_KILL_TREE` prüft die Control Plane `advanced.allow_processes` (Operator-Allow-Liste, aufgelöst über `/proc/<tgid>/exe`) und die verifizierte Wartungskette. Bei Treffer wird der Kernel-Freeze mit `XDR_GROUP_CONT` **freigegeben statt gekillt**; die Evidenz-/Incident-Projektion ist für ein anhaltendes Wartungsfenster 15 Minuten gedrosselt (der Freeze selbst wird weiterhin bei jedem Record freigegeben), damit ein langes Distributions-Upgrade keine neue Incident-Lawine erzeugt.
- **Mail-/Panel-Dienste (`AP 1.2`, Live-Remediation):** Dovecot mit `mail_crypt` wird nicht mehr als Ransomware fehlklassifiziert: `/usr/sbin/dovecot`, `/usr/lib/dovecot/{imap,lmtp,pop3,anvil,config}` sind als `(s_dev,i_ino)`-basierte **FULL-Ransom-Ausnahme** im Exec-Inode-Gate (`rust/gedefense-core/src/exec_inode.rs`); spezifische Tasknamen (`dovecot`, `imap`, `lmtp`, `pop3`, `anvil`) dienen nur als Fallback, wenn das Inode-Gate fehlt. Verifizierte Dovecot-Worker werden als Pool-Worker isoliert (`process_tree/tree.rs`, `MAIL_SERVICE_COMMS`), sodass Tree-Kills nie den Dovecot-Master-Baum treffen. Die Verschlüsselungs-Erkennung bleibt für diese Prozesse bewusst inaktiv, weil `mail_crypt` legitim hoch-entropisch schreibt.
- **Live-Sync `advanced.allow_processes` (`control/xdr_allow_sync.go`, neu):** Die Operator-Allow-Liste bleibt nicht mehr nur Go-seitig wirksam, sondern wird strikt validiert (absolut, root-owned, reguläre Datei, kein Symlink, nicht group/world-schreibbar, ausführbar) per Diff in die Kernel-Trust-Map synchronisiert (`EXEC_INODE_ALLOW_ADD`/`_DEL`, Ransom-FULL, **kein** Credential-Read). Startup nach Core-`PING` und nach jedem Settings-Apply/Rollback; Statuszähler/Events, bounded Retry, keine Pfad-Leaks. Bewusster Restpunkt: kein periodischer 60-s-Reconcile. Doku: `docs/operations/OPERATIONS.md`.
- **Shebang-Wartungshärtung (`FIND-NEW-05`):** Eine Shebang-Wartungskette wird nur noch akzeptiert, wenn der reale Interpreter (`/proc/<pid>/exe`) nicht-leer, absolut, nicht `(deleted)` und unter den Trusted Roots liegt (Rust `process_tree/maintenance.rs` + Go `xdr_maintenance.go`, mit Negativtests für `/tmp`-Interpreter, leer, deleted, relativ).

### AIDE-Kompatibilität mit Nemesis-Canaries (`AP 2`)
- **Managed AIDE-Exclusion (`packaging/scripts/gedefense-aide-canary-exclusion`, neu):** Legt ausschließlich `/etc/aide/aide.conf.d/99-vgt-gedefense-canaries` mit exakt `!/var/lib/vgt/gedefense/canaries` an, wenn das AIDE-Include-Verzeichnis existiert: idempotent, atomar (`O_EXCL`-Tempdatei + `rename(2)`), root-owned `0644`, Symlink-/TOCTOU-geprüft (keine Symlinks, kein group/world-writable Verzeichnis, kein Überschreiben fremder Regeln), `--check` read-only, `--remove` nur der eigenen Datei. `dailyaidecheck.service` wird damit nicht mehr durch legitime Canary-Reads in `FREEZE_EXECUTION` geblockt.
- **Verdrahtung:** One-Click-Installer (non-fatal, damit ein gesunder Stack nie wegen einer fehlenden AIDE-Regel zurückgerollt wird), Source-Bootstrap/Prebuilt-Payloads, Paket-Post-Transaction (`gedefense-provision --aide-exclusion`, pacman-Hook), `pre_remove`/Uninstall, `validate-installed-linux-host.sh` (Host-Gate) und Doku (`docs/operations/ONECLICK-INSTALL.md`, `docs/INSTALLATION.md`, `docs/TROUBLESHOOTING.md`). **`CANARY_SUSPICIOUS_SYSTEM_ACCESS` in `control/deception.go` bleibt unverändert scharf** – nur die AIDE-Dateiauswahl wird auf exakt das Canary-Verzeichnis verengt.

### Memory-Leak, Event-Flut und RAM-Hygiene (`AP 3`)
- **SBC-Platzhalter (`control/sbc_graph.go`):** `sbcNormalizeExecutable()` verwirft `"unknown"`, `"kernel"`, leere/relative/nicht existierende Pfade und >PATH_MAX-Werte → `sbcEntityKey()` weicht auf `proc:<pid>` bzw. `evid:<hash>` aus. Der globale `exe:sha256("unknown")`-Sammel-Bucket (46 % aller Evidence-Records) entfällt; Evidence-ABI/Rule-IDs unverändert.
- **Cross-View-Deduplizierung (`control/xdr_crossview_policy.go`, `control/xdr_crossview.go`):** `claimCrossViewRecord()` keyt nicht mehr auf `event.TsNS`, sondern auf `(domain, kind, pid, ino)` mit Cooldown (20 min generisch). `LIB_DELETED` (wartungsbezogener `(deleted)`-Hinweis, 20 min) und `LIB_FOREIGN` (echte Fremd-Bibliothek, 15 min) sind getrennte Klassen und unterdrücken sich nicht gegenseitig; neue `ino`/`pid` bleibt ein neuer Schlüssel. Kein 20-Sekunden-Endlos-Incident mehr.
- **Map-Bucket-Compaction (`control/memory_hygiene.go`, neu):** `compactSeenMap()` rebuildet überalterte `*Seen`-Maps in frische Maps (Go gibt Hash-Buckets frei), eingebunden in `crossViewSeen`, `probeSeen`, `bpfGuardSeen`, `ransomSeen`, `selfGuardSeen`; TTL-/Dedupe-Semantik unverändert.
- **Heap-Deckel & GC-Hygiene:** `GOMEMLIMIT`-Auswertung mit Default **512 MiB** (geclampt 256 MiB–4 GiB, Env `GOMEMLIMIT` respektiert) via `debug.SetMemoryLimit` beim Daemon-Start; `packaging/systemd/gedefense-control.service` erhält `MemoryHigh=512M`/`MemoryMax=640M`. `runtime/debug.FreeOSMemory()` nach erfolgreichem Evidence-Ledger-Full-Verify, nach Ledger-Rotation/Archivierung und nach Case-Store-Repair (außerhalb der Locks, keine Dauerläufe).
- **`6.3.1`-Fix beibehalten:** `pin_matches_kernel_object_name()` in `rust/gedefense-core/src/cross_view/procfs.rs` bleibt unverändert (kein `bpf_pin_tamper`-Fehlalarm bei Pin-Namen > 15 Zeichen).

### Operations-Hygiene, StyX & Status-Genauigkeit (`AP 4`)
- **`startup_reconcile`-Reihenfolge (`control/main_wire.go`, `control/transactions.go`, `control/transactions_reconcile.go` neu):** Applied-Transaktionen werden erst nach bestätigtem Core-IPC-`PING` und nach dem persistenten Profile-Abgleich verglichen. Ein Transportausfall wird als **deferred** (Status `reconcile_deferred`, Retry alle 5 s) statt als Drift gemeldet; erst nach erneutem Abgleich wird reconciled. Echte Abweichungen bleiben fail-closed (`recovery_required`), der Retry stoppt bei integrity-/recovery-pflichtigem Store. Der Sysctl-Applier nutzt den persistierten Profilkatalog der Fabric-Revision statt nur Compile-Defaults.
- **StyX `per_cell`-Toleranz (`control/styx_cgroup_resolve.go`, `control/styx_syncer*.go`):** Eine konfigurierte Zelle, deren Unit gestoppt ist (kein Cgroup im unified Tree), wird pro Zelle als `inactive` (`paths_inactive`, in `identities[]` sichtbar) gemeldet; nur echte Inspektionsdefekte bleiben `unresolved` und global `degraded`. Ein gestoppter optionaler Dienst blockiert das StyX-Subsystem nicht mehr.
- **Dynamischer `core_mode` (`control/status_core_mode.go`, neu):** Der `titan-exec:`-Token im Status wird aus dem gepollten `TITAN_EXEC_STATUS` projiziert (applied → bestätigter Modus; inactive/failed/pending → `inactive`/`unknown`; capability-missing → Core-String unverändert). Andere Capability-Suffixe und das JSON-ABI bleiben unverändert; der statische Startup-String `titan-exec:off` wird nicht mehr als aktueller Modus ausgegeben.
- **Operator-Doku (`docs/operations/OPERATIONS.md`):** XDR-Prozess-Ausnahmen (`advanced.allow_processes`) ausschließlich über `PUT /api/v1/settings/xdr` (RBAC, Preview, `expected_revision`, RELOAD ohne Neustart) statt direkter Live-Edits an `/etc/vgt/gedefense/gedefense.toml`; Status-Hinweise zu den AP-4-Feldern.

### Test- und Release-Hygiene
- **Zeitbomben-/Drift-Tests repariert:** `control/review_queue_test.go` lädt die Queue jetzt mit derselben injizierten Test-Clock (der feste 2026-11-24-Fixture überschritt nach 7 Tagen die TTL und schlug auf jedem Host nach dem 2026-12-01 fehl); `packaging/tests/install-smoke.sh` erwartet den seit `6.3.0` gültigen bpffs-Pin-Grant `-/sys/fs/bpf/gedefense` der Core-Unit.

## 6.3.1 — 2026-11-29 — GeDefense Vasili Edition (CE · Community Edition, Arch/Rolling & Kernel 7.3 Hardening)

Focused reliability, rolling-distro, and kernel-7.3 maintenance release on top of `6.3.0`, keeping the **`GeDefense Vasili Edition`** identity and clarifying the edition & licensing model (**CE — Community Edition** under `AGPL-3.0-only` for home use, all private computers & servers, plus custom **Business** and **Mil** editions on request):

### Reliability, kernel 7.3 & rolling-distro fixes
- **No partial upgrades on Arch/pacman (`scripts/oneclick-installer-header.sh`, `scripts/desktop-oneclick-header.sh`, `scripts/audit/01_shell_and_secret_hygiene.sh`, `scripts/tests/check_installer_templates.sh`):** Eliminated `pacman -Sy <pkg>` invocations that could trigger partial upgrades and Qt6/SDDM ABI skew; installers now verify installed packages read-only via `pacman -Q` first, fail closed by default (or accept explicit `--allow-system-upgrade` for full `pacman -Syu`), include an automated Qt6/systemlib ABI check (`scripts/rollback-gedefense.sh`), and enforce an automated static audit ban on partial-upgrade `pacman -Sy` invocations.
- **Usrmerge & desktop auth paths in AP-1 `exec_inode` gate (`rust/gedefense-core/src/exec_inode.rs`, `rust/gedefense-core/src/exec_inode/attach.rs`):** Added canonical `/usr/bin/*` usrmerge paths alongside `/usr/sbin/*` and desktop/PAM authentication helpers (`polkit-agent-helper-1`, `sddm-helper`, `sddm`, `kscreenlocker_greet`, `gdm-session-worker`, `/usr/lib/ssh/sshd-session`), plus pre-flight self-protection ensuring `credential_guard` stays fail-open unless a host auth verifier (`unix_chkpwd`/polkit) actually resolved.
- **Universal package-manager & toolchain ransomware exemptions + observe discipline (`rust/gedefense-core/src/exec_inode.rs`, `rust/gedefense-core/src/ransom/{core.rs,policy.rs}`, `control/xdr_lineage.go`):** Added `pacman`, `makepkg`, `yay`, `paru`, `dnf`, `rpm`, `zypper`, Go (`go`, `compile`, `link`, `cgo`, `asm`), compiler/build (`gcc`, `g++`, `clang`, `ld`, `make`, `cmake`, `ninja`, `cargo`, `rustc`), and archive tools (`tar`, `gzip`, `zstd`, `git`) to `SYSTEM_RANSOM_PATHS` and `TRUSTED_COMMS`; kept kernel ransomware freezing disarmed in `observe` mode until explicitly promoted (`canary`/`enforce`).
- **Linux 7.3 BPF verifier & `systemd 262` compatibility (`rust/gedefense-ebpf/src/persistence*.rs`, `scripts/oneclick-installer-header.sh`, `scripts/validate-installed-linux-host.sh`):** Fixed variable `ctx.arg(...)` pointer-offset arithmetic in the persistence `mmap_file`/`ptrace_access_check` LSM hooks so all hooks pass the Linux 7.3 BPF verifier (`const` slots after ABI check), added `stop_gedefense_units()` for atomic `systemd 262` batch stop handling, accepted `+styx-rx` in `core_mode` validation, fixed `python3 -c` stdin pipe parsing in upgrade status/posture helpers, fixed UTF-8 installer log messages, added optional `x86_64-unknown-linux-musl` detection in `build_rust_stack()`, replaced deprecated `Qt::UTC` with `QTimeZone::utc()` in `desktop/tray/tests/tst_popup_render.cpp`, and eliminated the FD-reuse race in `rust/gedefense-core/src/on_write_tests.rs` via `F_DUPFD_CLOEXEC`.

### Edition & licensing alignment
- Branded as **GeDefense Linux `6.3.1` — *GeDefense Vasili Edition (Community Edition / CE)*** across `README.md`, `README.de.md`, `README.ru.md`, `README.zh.md`, with dedicated navigation & licensing sections (**CE** free under `AGPL-3.0-only` for home use/private computers & servers; **Business** and **Mil** individually tailored on request).

## 6.3.0 — 2026-11-26 — GeDefense Vasili Edition (Anti-Spyware Sensor Hardening `AP-0`–`AP-9`, Refactoring & HardRed 1.3 Validation)

Security, Anti-Spyware, and architectural modularization release on top of `6.2.1`, implementing `AP-0`–`AP-9` (`static-pie` musl core, `exec_inode` BTF trust, attach-time `BPF_GUARD`, 8-domain `CrossView`, `io_uring`/LKM `KernelHooks`, `PersistenceGuard` + peripheral sensors, `StyX Phase-2` PCR + 5-signal DNS tunneling + `GIEF v1.0 / SBC Fusion`, `PermitV1` broker + persistent review queue + explainability, opt-in `Chameleon` identity profile, and `ARES` self-defense `S09`/`S12`/`R6`/`S08`/`S15`), plus 5-wave clean codebase modularization and post-release fixes (`cross_view` 15-char `BPF_OBJ_NAME_LEN` matching, `persistenceBenignRootProcRead` non-attach procfs status triage, multi-CPU `sec_crit` SMP skew tolerance, dynamic local-host `StyX` mask exclusion, and pooled PHP-FPM panel worker isolation). Full details: [`docs/ANTISPYWARE.md`](docs/ANTISPYWARE.md) · [`docs/V6.3.0-RELEASE.md`](docs/V6.3.0-RELEASE.md) · [`docs/V6.3.0-VERIFICATION.md`](docs/V6.3.0-VERIFICATION.md).

> **VGT Benchmark Validation (`6.3.0`):** Measured with the VGT-owned, reproducible **[VGT HardRed](https://github.com/visiongaiatechnology/redhard)** harness (not an external third-party certification): **HardRed 1.2 Standard Security Benchmark** **`94.95 / 100 · PASS`** (`96.73` Efficacy · `100.0` FP-Resilience vs. `6.2.1` `94.73`), **ARES 1.2** (`86.90 / 96.68 / 93.46`, Self-Protection `90.00`), and **HardRed 1.3 + Anti-Spyware (`S16`–`S20`)** **`90.09 / 100 · PASS`** (`100.0%` Det TPR / `75.0%` Prev TPR / `0.0%` Protection-FPR across all domains; ARES 1.3 `86.90 / 96.52 / 87.70`, `54/54` chains interrupted).

### Sensor hardening & kernel defense
- **Static musl core & self-protection (`AP-0`):** `gedefense-core` release build is `static-pie` with no `NEEDED` entries (no glibc/LD_PRELOAD surface); BPF pin/detach guard, ring-drop accounting and periodic canary self-test report `XDR.SELF_TAMPER`/`SBC-EVID-08` health facts.
- **Executable-inode trust (`AP-1`):** credential-guard and ransomware trust decisions use BTF-resolved `(s_dev, i_ino)` of `mm->exe_file->f_inode` against `TRUSTED_EXEC_INODES` instead of `bpf_get_current_comm()`; `prctl(PR_SET_NAME)` impersonation of `sshd`/`sudo` no longer grants access, and `MALWARE_DENIED_INODES` accepts behavioural-carrier locks with TTL/restore + ledger hash.
- **Attach-time eBPF guard (`AP-2`):** `security_bpf_prog` LSM, `sys_enter_bpf` tracepoint and BTF-gated `check_helper_call` kprobe capture raw helper IDs before `do_misc_fixups` and build a per-program risk bitmap (`bpf_probe_write_user`, `bpf_override_return`, `bpf_send_signal`) → observe-first `XDR.BPF_ANOMALY` / `XDR.BPF_ROOTKIT_HELPER`.
- **8-domain cross-view (`AP-3`):** independent BPF ID-gap scan, direct `NETLINK_SOCK_DIAG` (`inet_diag_req_v2`, `packet_diag_req` + `PACKET_SHOW_FILTER`) without `ss`, `iter/task` vs `getdents64` vs `/proc/<pid>/stat`, LKM/ftrace and library/pin cross-view → `XDR.HIDDEN_BPF_PROG`, `XDR.HIDDEN_PROCESS`, `XDR.PORTLESS_RAW_TAP`, `XDR.HIDDEN_SOCKET`, `XDR.LKM_HIDDEN`, `XDR.FTRACE_HOOK_ANOMALY`, `XDR.BPF_LINK_TAMPER` (fixed tap allowlist, observe-only).
- **io_uring/LKM closure (`AP-4`):** BTF-optional `uring_override_creds`/`uring_sqpoll`/`uring_cmd` LSM hooks, io_uring tracepoints and pre-stealth module-load capture; opt-in `kernel.io_uring_disabled` (never default 2) and `vm.memfd_noexec=2`; custom hardening mask extended to `0x00df_ffff`.
- **Persistence/peripheral integrity (`AP-5`):** write/audit coverage for `ld.so.preload`, linker config, `sshd`/`sudo`/`su`/`login`/`curl` library maps against the package DB, systemd generators/drop-ins, udev/PAM/`authorized_keys`, plus camera/microphone/evdev, user/browser secrets and memory-scraping sensors.

### StyX, GIEF and evidence model
- **StyX phase 2 (`AP-6`):** new `cgroup_skb/ingress` observer makes RX observation real; bidirectional PCR `(tx-rx)/(tx+rx)` in 5-minute windows with strict `XDR.STYX_PCR_EXFIL` gating (PCR > 0.60 exactly, ≥ 256 KiB, real ingress OBSERVED) and honest `NONE`/`TEMPORAL` degradation otherwise.
- **DNS tunnelling (`AP-6`):** bounded UDP/53 capture over `sendto`/`sendmsg` with a rejecting 64-byte record, five independent signals (Shannon > 3.5, Zipf divergence ≥ 3.0, FQDN > 50, TXT/NULL > 10 %, > 100 subdomains/h) and `XDR.DNS_TUNNEL` only at ≥ 3 simultaneous signals; benign CDN corpus does not fire.
- **GIEF v1.0/SBC (`AP-6`):** versioned `gief/v1.0` envelope on every finding (capability, correlation quality, `SBC-PROV-01`…`SBC-EVID-08`, evidence hashes, blindspots) and a bounded time-weighted SBC entity graph (30-minute half-life) that adds context only — decision fields stay byte-identical.

### Reliability, false-positive control and governance
- **PermitV1 broker (`AP-7`):** unified `vgt-gedefense-permit-v1` (AUTHORIZED/TOLERATED/ANALYST_MODE, SHA-256/inode/parents/scope/TTL, Ed25519 ledger audit, encrypted store, fail-closed on corruption, never AUTHORIZED unsigned); suppression-only, 0 auto-kills in the dev-build never-auto-block simulation; built-in TOLERATED profiles for dev/container/security-tool/web-pool processes.
- **Review queue, prune, explainability (`AP-7`):** persistent encrypted TTL queue with 256 MiB disk reserve, evidence-first `QUARANTINE_PRUNE` (Rust core + API), and mandatory per-finding explainability (`stages`, `rules`, `evidence_hashes`, `capability_status`, `exonerating_evidence_hint`, `blindspots`).
- **ARES S09:** TUF-grade `2-of-3` Ed25519 threshold feed/rule signatures, root/content/snapshot roles with short expiry, monotonic anti-rollback epoch, signature-independent semantic guard (≤ 20 % deletion diff budget, untouchable system paths, no global wildcard allowlists, RE2 complexity), parser-cell isolation and Last-Known-Good rollback.
- **ARES S12:** independent `SEC_CRIT_EVENTS` high-priority ring plus per-`(class,cgroup,uid)` token buckets (512 / 512 per second) for bulk emitters; critical evidence can never be displaced by exec/log spam; `XDR.TELEMETRY_FLOOD_SUPPRESSION` + `capability.degraded` on controlled overflow, no silent fail-open.
- **ARES R6/S08/S15:** server-enforced Observer/Operator/Critical-Unlock roles with bounded step-up (dedicated HMAC proof or gateway password re-authentication, replay-cached) and bounded brute-force lockout; `SBC-EVID-08` self-tamper evidence is pushed to the out-of-band witness before the local log append (bounded/deduped), with an explicit not-ROBUST report when no witness is configured.
- **Chameleon (`AP-8`):** opt-in install profile with bounded signed manifest, neutral sockets/paths/ports, same-length neutral rename of kernel-visible eBPF program/map identifiers at load time (`Ebpf::load` on a patched `.strtab`) and admin-recoverable mapping audit; invalid manifests are fatal, no runtime self-mutation.

### Verification & engineering
- Rejecting-decoder corpora for all new wire structs, BTF-inode/`prctl` spoofing negatives, BPF ID-gap and sock_diag loopback tests, S09 poisoning corpus, S12 flood/critical-ring real-kernel smoke, PermitV1 never-auto-block and RBAC/witness corpora.
- Observed gates: Rust common **97** / core **259 passed, 0 failed** (5 ignored real-system smokes); Go control + gateway tests and `-race` pass; **24/24 fuzz targets** pass; `security-audit.sh` PASS with new AP-0…AP-9 anchors and ELF checks; eBPF release object **471,400 B**; WSL2 root kernel smokes: AP-6 ingress 9 live FlowEvents + PCR, DNS 2 real capture records, S12 0 % critical-record loss under an 8×400 exec flood (2 678 bulk records throttled).
- Quality pass: new V6.3.0 production files split to the ≤ 500-line guideline (structure-only, audit/test verified); remaining pre-existing large files go to the post-release refactoring waves.
- Version bump to **6.3.0** across `VERSION`, Control, Gateway, Rust workspace + `Cargo.lock`, AstraeaOS contract, Arch `PKGBUILD`, OneClick headers, READMEs, `CHANGELOG.md` and `docs/operations/RELEASE-NOTES.md`; release assets follow the `VGT_GeDefense_V6_6.3.0_*` / `GeDefense-6.3.0-*` naming.
- NOT_TESTED (documented, no claim): live BPF-LSM attach/deny, production systemd host E2E, Chameleon on a live host/`bpftool`, browser→gateway TLS step-up, external witness acknowledgement, real TUF publisher/R5 parser path, live S12 quota enforcement and live daemon `SEC_CRIT_*` transport.

## 6.2.1 — 2026-11-23 — Kernel Behavioral XDR, Inode Quarantine Lock & Service-Pool Isolation

Security, kernel behavioral XDR, and service-pool isolation release on top of `6.2.0`, lifting GeDefense Linux from `86.16` to **`93.31 / 100 (PASS)`** in the VGT HardRed benchmark while cutting average endpoint damage ratio to **`8.6%`** and beating the OSS Best-of-Breed stack (**`55.40 / FAIL`**) across efficacy, FP resilience, containment latency, and memory/CPU efficiency (`88.4 MiB` vs. `1,761.0 MiB` RSS). Release note: `docs/V6.2.1-RELEASE.md` · Raw results: `benchmarks/vgt-hardred-6.2.1/`.

### Kernel behavioral XDR & malware inode lock
- **Core quarantine boundary (`FIND-G-001`, `rust/gedefense-core/src/quarantine.rs`):** Enforced explicit path allowlists (`CORE_QUARANTINE_ALLOWED_ROOTS`) and forbidden-root denylists (`CORE_QUARANTINE_FORBIDDEN_ROOTS`, covering `/proc`, `/sys`, `/run`, `/boot`, `/bin`, `/sbin`, `/lib*`, `/usr`, `/etc`, `/var/lib/vgt`, `/etc/vgt`, `/opt/vgt`, and `/dev` except `/dev/shm`) directly in `decode_path()`, plus `capture_open_fd_only()` for post-inode-lock Vault encryption without broad `CAP_DAC_OVERRIDE` privileges.
- **BPF-LSM malware inode quarantine lock (`rust/gedefense-ebpf/src/credential_guard.rs`, `rust/gedefense-core/src/{credential_guard.rs, on_write.rs}`):** Added `MALWARE_DENIED_INODES` (`4,096` entries) to enforce `-EACCES` at `file_open` for non-`gedefense-` processes even inside non-root `0755` drop directories where unlinking returns `EACCES`, while archiving the sample encrypted (`"on-write-inode-locked"`).
- **Kernel behavioral XDR & subshell `argv` capture (`rust/gedefense-*/src/xdr_kernel.rs`, `control/{coreipc_xdr_kernel.go, xdr_kernel.go, xdr_rules.go}`):** Added `EXEC_ARGV_EVENTS` (`512`-byte ring capture across `sys_enter_execve`/`execveat` + `sched_process_exec`), `KERNEL_PROBE_EVENTS` (`64`-byte capture for `sys_enter_ptrace` `XDR.PTRACE_ATTEMPT`, `socket_create` `SCTP`/`DCCP`/`RDS` `XDR.KERNEL_PROTOCOL_PROBE`, `openat`/`openat2` `XDR.CREDENTIAL_PROBE`, and sensitive `/etc` symlink attempts `XDR.SYMLINK_OVER_SENSITIVE`), `PENDING_COLD_OPEN` + `getname_flags` `kretprobe` fallback, and `KD.LINUX.DISCOVERY.ACCOUNT` / `KD.LINUX.DISCOVERY.SUID`.
- **Multi-CPU tracepoint activation (`rust/vendor/aya/src/programs/trace_point.rs`, `mod.rs`, `sys/perf_event.rs`):** Enables per-CPU perf tracepoint file descriptors across `online_cpus()` while maintaining a single BPF program entry.

### Service-pool isolation & control-plane responsiveness
- **Ransomware thresholds & pooled worker isolation (`rust/gedefense-common/src/ransom.rs`, `rust/gedefense-core/src/{process_tree.rs, ransom.rs}`, `rust/gedefense-ebpf/src/ransom.rs`):** Tightened `RANSOM_ENTROPY_DISTINCT_THRESHOLD` (`15 -> 6`) and `RANSOM_META_THRESHOLD` (`25 -> 18`), added `RANSOM_TRUST_POOL_METADATA` (`2u8`) for pooled web/DB daemons (`php-fpm*`, `lsphp*`, `httpd`, `apache2`, `nginx`, `openlitespeed`, `lshttpd`, `mariadbd`, `mysqld`, `postgres`, `redis-server`, `memcached`, `gitea`) to prevent routine cache-rename false positives while preserving high-entropy burst protection, and isolated compromised pooled workers via PPID-only `stop_process_descendants` / `collect_tree` (keeping pool masters and sibling workers online).
- **StyX beacon filter, async Chronos FIM & health cadence (`control/styx_beacon.go`, `control/xdr.go`):** Filtered loopback (`127.0.0.0/8`, `::1`), link-local/multicast, and unattributable kernel softirq flows (`pid=0` / `swapper/*` / `DstPort=0`) via `isIgnoredNonExternalFlow`; moved `ChronosScanner.Scan` onto an atomic-guarded background goroutine (`chronosRunning`); and tightened healthy `StyxFlowHealth` polling to `1s`.

### Version, benchmark archive & artifacts
- Product version bumped to **6.2.1** across `VERSION`, Control (`6.2.1`), Gateway (`6.2.1-access`), Rust workspace/`Cargo.lock`, AstraeaOS contract, Arch `PKGBUILD`, OneClick headers, READMEs, and `VGT_GeDefense_V6_6.2.1_*` / `GeDefense-6.2.1-*` release assets.
- Published sanitized VGT HardRed + REDHARD ARES results (incl. OSS Best-of-Breed comparison) in [`benchmarks/vgt-hardred-6.2.1/`](benchmarks/vgt-hardred-6.2.1/).

## 6.2.0 — 2026-11-21 — Defense Maximization & Telemetry Resilience

Major hardening release on top of `6.1.2`, driven by the VGT HardRed 6.1.2 evidence review. It closes the malware, endpoint-containment, StyX reboot-drift and flow-telemetry findings without weakening the `0.0 %` protection-FPR gate. Release note: `docs/V6.2.0-RELEASE.md`.

### Malware & artifacts
- **On-write malware sensor (M1.1):** an asynchronous fanotify `FAN_CLOSE_WRITE` watcher now covers the host drop paths `/tmp`, `/var/tmp`, `/dev/shm` and `/var/www` (configurable with repeated `--on-write-watch-root=`). It never registers a blocking `FAN_*_PERM` class, stays bounded (`sync_channel(256)`, file ≤64 MiB, signature probe ≤1 MiB), re-checks the SHA-256 under the quarantine broker lock and moves only confirmed-malicious files into the encrypted quarantine; XDR events `on-write-quarantined/-failed/-unavailable` and `on-write-scan-error` are emitted.
- **Bounded recursive archive inspection (M1.2):** ZIP (stored + deflate), GZIP (multi-member) and TAR (ustar/GNU, checksum, PAX/GNU long names) are inspected recursively with hard limits: depth 8, entry ≤16 MiB, total expanded ≤64 MiB, ≤10 000 entries, ratio 200:1; zip-slip/absolute/backslash/Windows paths are rejected fail-closed, malformed/unsupported members never silently pass. EICAR/signature hits inside members are reported as malicious.
- **Tmp visibility (M1.3):** `gedefense-core.service` runs with `PrivateTmp=false` and explicit read/write grants for exactly `/tmp`, `/var/tmp`, `/dev/shm`, `/var/www`; `/home` and `/opt` stay read-only and every quarantine operation remains fd-anchored (`openat2`/`O_NOFOLLOW`).
- **HTTP raw-body malware inspection (M1.3):** `POST`/`PUT` bodies with `application/octet-stream` or unknown content types now pass the Airlock byte/signature path (EICAR/webshell markers, score 110 → HTTP 403), not only multipart uploads; size/fast-pass bounds avoid the previous 503 timeout.

### Endpoint, ransomware containment & TITAN
- **TITAN Exec `untrusted` mode (M2.1):** global mode 4 blocks non-root-owned or world-writable untrusted exec paths; per-scope modes remain 0..3. eBPF ABI-2 adds inode-owner, dentry-parent and filename offsets; `TITAN_EXEC_REASON_UNTRUSTED_PATH`/`NON_ROOT_OWNER`/`WORLD_WRITABLE_PATH` (11–13) are parsed by the control plane. No allowlisted system binary and no system package tree is affected.
- **Process-tree/PGID kill (M2.3):** `XDR_KILL_TREE <pid> <start_ticks> <rule>`, `XDR_GROUP_STOP` and `XDR_GROUP_CONT` are implemented in the core. The bounded `/proc` snapshot (≤4096 processes, depth 64, ≤1024 signals) walks PPID descendants plus the process group, verifies every target with a before/after start-time check and `pidfd_send_signal(SIGKILL)`; PID 1–4, systemd/sshd/gedefense tasks and kernel threads are hard-protected. `XDR.RANSOM_*` rules are accepted as objective evidence.
- **eBPF ransomware sensor (M2.2):** `vfs_write`, `vfs_rename` and `vfs_unlink` kprobes feed a per-TGID tracker with integer-only entropy (distinct-byte SWAR popcount) and rename/unlink windows. Signal A (≥15 distinct high-entropy inodes/500 ms) and Signal B (≥25 rename+unlink/250 ms) emit bounded `RANSOM_ENTROPY_BURST`/`RANSOM_RENAME_STORM` events; the core resolves the real PGID and freezes the whole group immediately with reversible `SIGSTOP`, skipping trusted package/compiler comms to protect `apt`, `dpkg`, `tar`, `cargo` and builds. Control can later escalate with `KILL_TREE` or release with `GROUP_CONT`.
- **Credential-access guard (M2.4):** a `file_open` BPF-LSM program protects the inodes of `/etc/shadow`, `/etc/gshadow` and the bound secret files in `/etc/vgt/gedefense/secrets/`; only allowlisted auth/system comms (`unix_chkpwd`, `sshd`, `sudo`, `su`, `passwd`, `chpasswd`, `systemd*`, `gedefense*`) may read them, otherwise `-EACCES` + `CRED_GUARD` event. Fail-safe: an unarmed/unattached guard never blocks PAM/login paths, and the status reports `active=0` instead of a false claim.

### StyX & flow telemetry
- **Symbolic cgroup identities (M3.1/M3.2):** StyX cell modes and allow rules accept `cgroup_path` (and retain legacy numeric IDs); the control plane resolves the current cgroup2 inode from `/sys/fs/cgroup` on every sync, detects service-restart/reboot drift, atomically re-applies mode/allow rules and marks unresolved paths `degraded` instead of silently failing open. Legacy numeric IDs remain supported and are marked as such.
- **Flow-ring resilience:** `FLOW_EVENTS` grows from 4 MiB to 16 MiB; the core drains 64 records per poll (was 8) with a 16 KiB payload ceiling and the control plane raises its independent parser limit to 64/16 KiB/64 KiB response. This removes the observed `FLOW_RING_DROPS` starvation without touching the egress enforcement path.
- **Honest telemetry status:** `STYX_FLOW_HEALTH` is surfaced as emitted/dropped deltas, drop ratio, drain lag and a `telemetry_state` (`healthy/degraded/stale/unavailable/disabled`), explicitly separated from `enforcement_active`. The dashboard/overview shows “telemetry degraded” instead of an unqualified “active” when ring drops persist; degraded/recovered XDR events are emitted.

### WAF & inline edge
- SQL comment/whitespace normalization catches `1/**/oR/**/1=1--` and equivalent operator obfuscation; semicolon-chained query/form values are parsed as individual segments instead of a generic 400.
- New `L7.SQLI.SCHEMA_PROBE`, `L7.SQLI.COMMENT_OBFUSCATION`, `L7.SCANNER.RECON`/`USER_AGENT` and `L7.MALWARE.EICAR` rules; `L7.SCANNER.PROBE` (score 95) blocks secret-config probes such as `/.env`, `.git/config` and `wp-config.php.bak`.
- Large bodies (780 KB–1.5 MB) use a bounded shallow fast-pass (16 head/tail text chunks, at most 8 decode chunks) so benign large requests no longer hit the 503 timeout; deep mid-body encoded payloads beyond the bound are a documented trade-off.
- Pure rate-limit decisions now return deterministic `429` with `Retry-After` and consistent JSON; security blocks remain `403` with the socket verdict `block` (no fail-open).

### Hardening, context & packaging
- **CIS/Lynis hardening (M5.1):** the sysctl control catalog/preview/rollback covers `rp_filter`, `log_martians`, `icmp_echo_ignore_broadcasts`, `protected_hardlinks/symlinks`, `sysrq`, `perf_event_paranoid`, `tty.ldisc_autoload`, `tcp_syncookies`, `dmesg_restrict`, `kptr_restrict`, `yama.ptrace_scope` and `vm.swappiness`; `gedefense-provision` gains an opt-in, reversible CIS-L1 baseline for SSHD (`99-gedefense.conf`), `login.defs` UMASK, legal banners, module blacklist (`dccp`, `sctp`, `rds`, `tipc`, `cramfs`, `usb-storage`) and base auditd rules. Live SSHD/PAM changes are opt-in and never silently forced.
- **Kinetic→XDR attack stories (M5.2):** on `kinetic.block_applied` events (`PORT_SCAN`, `SYN_FLOOD`, `LOW_SLOW_SCAN`, `IP_RATE`) the control plane resolves the local service port from `/proc/net/tcp*`, attaches the MITRE technique and emits an `AttackStoryNode` with `has_lineage_or_chain=true`, closing the previously incomplete `NET-*` context.
- **Canary decoys:** the existing privileged canary root/broker remains the only deployment path; automatic distribution into `/home/*`, `/var/www`, `/srv` or `/tmp` is not enabled in 6.2.0. It requires a separate fd-anchored core deployer plus per-root write grants and is documented as a follow-up rather than silently widening the canary boundary.

### Audit follow-up fixes (2026-11-22)
- **On-write sensor no longer ignores non-root writers:** `classify_write()` no longer returns `None` for `owner_uid != 0`. Webserver (www-data), benchmark-user and attacker drops under `/tmp`, `/var/tmp`, `/dev/shm` and `/var/www` are now scanned and quarantined independent of the writer's UID. The non-executable signature/archive probe budget rises from 1 MiB to 16 MiB; the root boundary remains the watch root plus fd-anchored quarantine checks.
- **Persistent hardening state accepts the M5.1 vocabulary:** `HARDENING_SET` now recognizes `astraeaos-cis-l1`, a 21-bit custom mask (`astraeaos-custom-xxxxxx`) and all new CIS keys. The three shipped profiles were extended to the Go catalogue content (balanced/strict migrated from the 6.1 legacy content, which is still recognized on upgrade). `gedefense-core.service` gets exact `ReadWritePaths` grants for the new `/proc/sys` controls; `ProtectKernelTunables=true` remains.
- **Ransomware freeze is armed at core load and drained on the 100 ms tick:** `RansomCore` arms as soon as at least one kprobe attached; the control-plane drain cadence changed from 1 s to 100 ms so the core's `SIGSTOP` is not delayed by an idle IPC gap.
- **Credential guard allowlist covers local login and account tooling:** `login`, `cron`, `useradd`, `usermod`, `userdel`, `groupadd`, `groupmod`, `groupdel`, `gpasswd`, `chage`, `newgrp`, `vipw`, `pwck` and `grpck` were added; `apt`/`dpkg` maintainer scripts and local TTY/PAM logins no longer receive `EACCES` on `/etc/shadow`.

### Version and artifacts
- Product version **6.2.0** across `VERSION`, Control (`6.2.0`), Gateway (`6.2.0-access`), Rust workspace/`Cargo.lock`, AstraeaOS contract, Arch `PKGBUILD`, OneClick installer headers and README release links/badges. Artifact names are `VGT_GeDefense_V6_6.2.0_*`, `GeDefense-6.2.0-*`.

### Verification
- See `docs/V6.2.0-RELEASE.md` for the exact test ledger, WSL toolchain versions and the live-load items that remain release gates.

## 6.1.2 — 2026-11-20 — Installer Preconditions & Feed-Signing Hotfix

Targeted hotfix on top of `6.1.1`. Fixes four missing fresh-install `systemd` unit preconditions in the OneClick installer so all six service units start cleanly without requiring an intervening reboot, hardens post-upgrade status polling against non-JSON payloads, and fixes a 1-in-256 Ed25519 feed-signing key parser flake when a raw key ends in `0x0d`. Release note: `docs/V6.1.2-HOTFIX.md`.

- **OneClick installer (`scripts/oneclick-installer-header.sh`):**
  - `ensure_service_accounts()` now creates and verifies the `gedefense-desktop` system group in both `systemd-sysusers` and the `groupadd --system` fallback (required by `gedefense-control.service` `SupplementaryGroups=` and `vgt-gedefense.conf`).
  - `ensure_user_and_dirs()` now pre-creates and asserts `/run/gedefense-scan` (`0750 root:gedefense`), `/run/gedefense` (`2750 gedefense:gedefense-desktop`), and `/sys/fs/cgroup/vgt-cells` (`0775 gedefense:gedefense` when `/sys/fs/cgroup` exists) before `activate_release()` starts `gedefense-cell-helper.service`, `gedefense-core.service`, or `gedefense-control.service`.
  - `CERT_FILE` now uses the canonical `"${TLS_DIR}/access.crt"` (`/etc/vgt/gedefense/tls/access.crt`, migrating any legacy `${ACCESS_DIR}/access.crt` on upgrade and installing the served copy for `gedefense-access`), so `gedefense-access.service` `ExecStartPre` succeeds on fresh installs; `--help` now prints before the `root` check while installs remain root-only.
  - `reconcile_post_upgrade_posture()` guards non-JSON/empty responses cleanly in Python instead of printing a `JSONDecodeError` traceback during service restart.
- **Desktop packaging (`scripts/build-desktop-oneclick.sh`):** emits a portable basename entry in `GeDefense-*.run.sha256`.
- **Control (`control/feed_signing.go`, `control/feed_signing_test.go`):** `feedSigningKeyFileBytes()` checks single-`\n` terminated raw key sizes (`32`/`64` bytes + `\n`) before trimming `\r\n`, preventing valid binary Ed25519 keys ending in `0x0d` from losing their last byte.
- **Regression & release gates:** `scripts/tests/check_installer_templates.sh` verifies all four installer preconditions; version bumped to **6.1.2** across `VERSION`, Control (`6.1.2`), Gateway (`6.1.2-access`), Rust/`Cargo.lock`, AstraeaOS contract/PKGBUILD, Arch `PKGBUILD`, installers, and documentation.

## 6.1.1 — 2026-11-19 — Security & Kernel-Compatibility Hotfix

Hotfix release for the 6.1 line. It closes the confirmed findings of the 2026-11-18 and 2026-11-19 audits (including the findings that blocked the 6.1.0 deployment gate), isolates the privileged packet capture from the control plane, and adds Kernel 7.3 BTF compatibility. Deploy 6.1.1 instead of 6.1.0. Release note: `docs/V6.1.1-HOTFIX.md`.

### Security fixes
- **`VGT-AUDIT-20261118-GD61` (FIND-001…007, CHAIN-001/002):** RDS is denied on `family == AF_RDS` (tested shared predicate) instead of `protocol == 21`; `INET_DIAG` covers `AF_INET`+`AF_INET6` and the cBPF prefilter is generated from the configured ports for IPv4/IPv6; the worker guard no longer reports `active` with an unattached tracepoint, resyncs registry changes and excludes cgroups shared with the nginx master; the edge proxy strips inbound `X-Forwarded-For` and starts at boot; the LPE apply reports 503/409 on partial failure and enforces ASLR through the core sysctl path; the dashboard reads `catalogue`, surfaces LPE errors, and the V6.1 JS is mojibake-free.
- **`VGT-AUDIT-20261118-GD61-R2` (FIND-008, FIND-009):** privileged `AF_PACKET`/`CN_PROC` capture moved into the isolated `gedefense-capture-helper.service`; `gedefense-control.service` is back to zero capabilities and `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK`. The helper is a separate account/unit with a `0600` `SO_PEERCRED` Unix socket, no `AF_INET`/`AF_INET6`, no config/state access and an isolated runtime directory. Also fixed the undefined `renderAdvisoryRows` path in `exposure.js`, stripped `X-Real-IP` in the edge proxy, surfaced `strict_reason` in the Worker Guard UI, and corrected the Arch `PKGBUILD` version. Evidence: `docs/V6.1.0-AUDIT-REMEDIATION.md` §5.
- **`VGT-AUDIT-2026-11-19` quick profile (FIND-001…005):** parser-cell seccomp rejects every x32 syscall (`__X32_SYSCALL_BIT`) before the deny/socket rules; TLS sensor ALPN counters are bounded (32 keys + `(other)`) and the peer set is capped at 4096; lockdown auto-network-drop merges with the phase flags under shared ownership and survives `LOCKDOWN_PHASE`/`startup_rearm` refreshes (cleared by trigger/new epoch, `CLEAR` or explicit NET-off); USB console/hub/power-only classification requires complete interface counts and interface uevents de-authorize the parent device; the gateway strips every header nominated in the client `Connection` header before setting the attested Authorization/session headers. Evidence: `docs/V6.1.0-AUDIT-REMEDIATION-20261119.md`.

### Kernel compatibility & Cockpit
- **Kernel 7.3 BTF v1 extended header:** the Titan BTF parser accepts `24 <= hdr_len <= data.len()` instead of requiring exactly 24 bytes, so the 32-byte header of Kernel 7.3 no longer rejects the vmlinux BTF. Section starts use overflow-checked `hdr_len + offset`; undersized, truncated and out-of-image headers stay fail-closed. A 32-byte fixture test and an out-of-image rejection test cover the contract.
- **Two-stage traffic-light auto-cooldown (`control/overview_situation.go`):** worker crash storms and unmitigated critical/high alerts keep the hero cockpit on RED during the active `15m` escalation window, step down to YELLOW for `15m–60m` cooldown, and automatically return to GREEN (`calm_mitigated`) after `> 60m` without new storms/alerts while keeping 24h counters. Covered by `TestBuildOverviewSituationTrafficLights`.

### Version and artifacts
- Product version **6.1.1** across `VERSION`, Go Control (`6.1.1`), Access Gateway (`6.1.1-access`), Rust workspace/`Cargo.lock` (`6.1.1`), AstraeaOS contract, Arch `PKGBUILD`, OneClick installer headers and the README release links/badges. Artifact names are `VGT_GeDefense_V6_6.1.1_*`, `GeDefense-6.1.1-*`.

### Verification
- Linux: `go test -count=1 -timeout 1800s ./...` (control) and the gateway suite pass; Rust `cargo +1.97.1 test --locked -p gedefense-common -p gedefense-core -p gedefense-cell-helper` passes (common 43, core 121, cell-helper 41 + 1 root-gated ignored); `cargo +1.97.1 build --release` and the nightly eBPF `bpfel` build pass; `scripts/security-audit.sh` PASS, `validate-systemd.sh`/`validate-i18n.mjs`/install-smoke pass. See `docs/V6.1.0-VERIFICATION.md`, `docs/V6.1.0-AUDIT-REMEDIATION.md` and `docs/V6.1.0-AUDIT-REMEDIATION-20261119.md`.

## 6.1.0 — 2026-11-18 — Web Exposure, Worker Guard, TLS Sensor, LPE Guard & Edge Terminator (Module A–E)

- **Module A — Web exposure & posture engine (`control/internal/webposture`, `control/web_exposure.go`):** discovers running web daemons through `/proc` (no `os/exec`, no shell), inspects `/proc/<pid>/exe` ELF `.rodata` read-only for the nginx/Apache version, compile flags and static-OpenSSL evidence, parses nginx/Apache configuration roots for `listen … ssl`, `http2`, `quic`/`http3` and loopback reachability, and performs one bounded passive loopback ALPN probe (`crypto/tls`, `NextProtos: ["h2","http/1.1"]`) per listener. Advisory matches are version-range checked **and** reachability-gated, so an installed-but-unreachable server is never reported as exposed. API: `GET /api/v1/web-exposure/status`, `POST /api/v1/web-exposure/scan`, `GET /api/v1/web-exposure/advisories`.
- **Module B — Worker integrity guard (`control/internal/workerguard`, `control/worker_guard.go`, kernel `worker_guard.rs`):** watches only registered web-worker comm/uid identities for fatal `SIGSEGV`/`SIGBUS`/`SIGILL`/`SIGABRT`, distinguishes a single crash (medium audit event) from a crash storm (≥ `storm_threshold` in `storm_window_seconds` → CRITICAL incident + case `XDR.WORKER_CRASH_STORM`), correlates storms with the currently open :443 peers of the TLS sensor, and classifies worker cgroups for the existing Titan exec/mmap gate with `JIT_ALLOW = 0`. Master/control units are excluded by a built-in denylist and the operator exclusion list. The eBPF tracepoint source is additive (`WORKER_GUARD_*` command family); the netlink proc-connector source keeps the feature working on cores without the 6.1.0 object, and the status names which source is live.
- **Module C — TLS/ALPN sensor & h2 control-storm budget (`control/internal/flowguard`, `control/tls_sensor.go`):** userspace `AF_PACKET` sensor with a classic BPF filter (TCP 443/8443 payload starting `0x16`, QUIC UDP/443 long header), first ≤1536 bytes fed to the existing `ParseClientHello`/`TLSSecurityEngine` (SNI, ALPN offer, JA3/JA4, cipher suites) for every TLS stack, including static-OpenSSL NGINX builds where a `libssl.so` uprobe would see nothing. TCP byte accounting reads the kernel-maintained per-socket counters (`INET_DIAG` `bytes_received`/`bytes_acked`, `segs_in`/`segs_out`) in a bounded LRU — no XDP ingress-only ratio, no port-spoof map eviction. The storm predicate is `rx_bytes > threshold ∧ rx > ratio·tx ∧ avg_pkt_len < limit ∧ segs_in ≫ segs_out`, so a multi-GB upload with 1300–1460 B packets never triggers; response is staged alert → throttle plan → ban TTL only on persistence or worker-SIGSEGV correlation.
- **Module D — LPE kill-chain blocker (`control/internal/lpeguard`, `control/lpe_guard.go`, eBPF `socket_create`):** per web-worker cgroup socket policy denies `AF_PACKET`, `AF_TIPC`, `AF_VSOCK`, `SCTP`, `DCCP` and `RDS` in the existing LSM hook (policy bits 1..6, bit 0 = the pre-existing non-UNIX deny), plus a StyX `web-ingress-only` profile (loopback, configured backend CIDRs and DNS only) and a hardening baseline for `kernel.randomize_va_space = 2` and the `sctp`/`dccp`/`rds` module blacklist. Every apply path reports the kernel capability it actually got.
- **Module E — Memory-safe edge terminator (`control/internal/edgeproxy`, `control/edge_proxy.go`):** optional Go `crypto/tls` + `net/http` ingress terminator in front of NGINX/Apache, with explicit RFC-9113 limits (`MaxConcurrentStreams`, `MaxReadFrameSize`, header/body budgets), structural inline WAF (traversal, control bytes, ambiguous framing, header/body ceilings — no signature false positives), bounded per-peer rate budget and HTTP/1.1-only upstream. Default off, loopback-only, refuses to start without a valid certificate; backend HTTP/2 remains the hardened NGINX path until the V7 edge lands.
- **Dashboard (10 new views):** Web Exposure, Worker Guard, TLS Sensor, LPE Guard, Edge Proxy and the five formerly API-only V6 panels **StyX**, **Titan Exec**, **Parser Cells**, **Emergency Lockdown** and **Witness**. Each view has live status, its own Settings tab rendered from the server-side fabric schema, and confirmation dialogs for destructive actions. Every value is editable, can be disabled again, and is validated server-side.
- **Settings v18:** five additive namespaces (`web_exposure`, `worker_guard`, `tls_sensor`, `lpe_guard`, `edge_proxy`). A v17 document upgrades unchanged with all new features off (sensor defaults safe), and the migration names every seeded namespace. Existing StyX/Titan/Parser/Lockdown/Witness namespaces are unchanged.
- **Kernel/toolchain:** `WorkerCrashEvent` wire record + `signal:signal_deliver` tracepoint in a separate eBPF module, LSM policy bit extension with backward-compatible flag validation, `WORKER_GUARD_*` core commands and a capability-classifying Go client (`coreipc_worker.go`). Go module language level raised to 1.24 for the standard-library `http.HTTP2Config`; the toolchain floor remains `go1.27.4`.
- **Honesty:** a missing tracepoint, LSM hook, `AF_PACKET` capability, certificate or core command family is reported as `inactive`/`error` with the concrete reason, never as enforced.

## 6.0.3 — 2026-11-17 — Case-Pipeline Fail-Visible Normalization & Audit Gate Hardening

- **End-to-end lowercase incident severity normalization (GD-SEV-001):** Fixed silent high/critical case suppression where `morpheus_rasp`, `styx_egress`, `styx_beacon`, and `deception` emitted uppercase `"CRITICAL"`/`"HIGH"` severities that `CaseEngine.IngestIncident` skipped with `return nil` while `State.AddIncident` reported case history healthy (`noteCaseHistorySuccess()`). Normalized severities across all producers, `emitStyxBeaconIncident`, `State.AddIncident`, `appendIncident`, and made `CaseEngine.IngestIncident` fail-visible on unknown severities (`info`/`low` stay silent no-op without error; `warning`/`high`/`critical` always ingest).
- **Dashboard severity class normalization (`control/web/xdr.js`, `l7.js`, `render.js`, `app.js`):** Normalized CSS severity class names via `.toLowerCase()` across modern XDR, L7 findings/drawers/attack-story nodes, events/incidents tables, and case rows so `.severity-badge.critical`/`.high` styling renders consistently.
- **Deterministic audit gate on clean checkouts (`scripts/security-audit.sh`):** Removed the conditional `if (root / 'Next.md').is_file()` gate dependency on gitignored `Next.md` and bound the Point-4 verification anchor directly to tracked `docs/POINT4-PHASE1-REPORT.md`.
- **UI & installer refinements:** Protection overview styling/i18n updates (`control/web/app.css`, `i18n.js`, `index.html`, `protection.js`, `v4.css`) and OneClick installer header improvements (`scripts/oneclick-installer-header.sh`).

## 6.0.1 — 2026-11-16 — GeDefense V6 Server-Safe Auto-Arm & Scanner Calibration Hotfix

- **Emergency Lockdown stays opt-in (`control/runtime_settings.go`):** Removed automatic activation of **Emergency Lockdown** (`lockdown.enabled` + `lockdown.auto_arm` with `network_lockdown=true` and `require_sources=1`) from `ApplySafeV6DefaultsOnEnforce()`. On `enforce`, GeDefense V6 continues to auto-enable **StyX** (`monitor`), **Titan Exec Gate** (`contain`), and **Ephemeral Parser Cells** (`enabled`), while both **Emergency Lockdown** and **Witness** stay explicit operator opt-in so a single host scanner/maintenance event cannot unexpectedly cut off remote SSH/HTTPS connectivity via `XDP_DROP`.
- **AIDE & Linux integrity/AV scanner canary calibration (`control/deception.go`):** Added `aide`, `aide.wrapper`, `updatedb.*`, `tripwire`, `samhain`, `rkhunter`, `chkrootkit`, `clamscan`, `clamd`, `freshclam`, and `osqueryd` to `isSystemOrScannerAccessor` so scheduled integrity checks running under dedicated unprivileged service accounts (such as Ubuntu/Debian `_aide`) are classified as `CANARY_SUSPICIOUS_SYSTEM_ACCESS` (`HIGH`) instead of `CRITICAL` / `CANARY_UNAUTHORIZED_PROBE`.
- **V6 OneClick post-activation `core_mode` validation (`scripts/oneclick-installer-header.sh`, `scripts/validate-installed-linux-host.sh`):** Updated the live status check to accept V6 capability suffixes (`+titan-exec:*`, `+lockdown:*`) alongside `native`/`generic` and `+bpf-lsm-cell`.
- **Root-mode OneClick Rust test fixes (`rust/gedefense-core/src/lockdown_hardening.rs`, `rust/gedefense-core/src/quarantine.rs`):** Fixed `untyped_values_are_never_claimed` and `copy_quarantine_aborts_when_the_source_cannot_be_removed` so `cargo test` inside `0700` `root`-owned OneClick installation workspaces succeeds reliably.
- **Relative `.sha256` sidecars (`scripts/package-artifacts.sh`):** Generated `VGT_GeDefense_V6_${VERSION}_OneClick.run.sha256` with a basename path instead of an absolute build host path.

## 6.0.0 — 2026-11-15 — GeDefense V6 Anti-Spyware & Sovereignty Architecture

GeDefense **V6 (6.0.0)** introduces the 5-point anti-spyware defense-in-depth architecture on top of the hardened V5/5.2.0 foundation (Runtime Settings **v17**). During `observe` and `canary` phases all five subsystems stay **off / fail-closed**; once GeDefense is armed (**`enforce`**), because no dedicated V6 Web UI panel ships yet, `gedefense-control` automatically activates the safe V6 baseline (**StyX** `monitor`, **Titan Exec Gate** `contain`, **Ephemeral Parser Cells** `enabled`, **Emergency Lockdown** `enabled` + `auto_arm`), while **Witness** stays **opt-in** (requires external peer endpoint/pinning) and explicit operator API overrides remain sticky:

### New Subsystems (Phase 1, Default-Off)
- **Point 1 — Titan + eBPF-LSM Exec & Shared-Library Gate (`docs/POINT1-TITAN-EXEC-GATE.md`):** kernel eBPF LSM execution/mmap path enforcement (`bprm_check_security`, `mmap_file`, `task_fix_setuid`) paired with split-BTF / ctime awareness and unprivileged Go-Control policy synchronization over VGT3. Reports honest `inactive` host layer state when `/sys/kernel/security/lsm` lacks `bpf`.
- **Point 2 — Ephemeral Parser Cells (`docs/POINT2-PARSER-CELLS.md`):** Qubes-light sandboxed parser worker lifecycle managed exclusively by the dedicated root helper unit `gedefense-cell-helper.service` over an HMAC-authenticated `VGTGC2` Unix socket (private namespaces, tmpfs/pivot_root, seccomp, cgroup-v2 bounds, TTL/burn ledger, unprivileged import/export split).
- **Point 3 — StyX Egress & C2/Beacon Detection (`docs/POINT3-EGRESS-BEACON.md`):** eBPF egress enforcement + periodic beacon/exfiltration correlation (`styx_flow`) while keeping default `mode=off` behavior byte-identical to 5.2.0.
- **Point 4 — Out-of-Band Witness Client (`docs/POINT4-WITNESS.md`):** signed checkpoint witness publishing with privacy-preserving digests, `ledger_epoch` rotation guard, SSRF/DNS-rebinding-hardened dialer (blocking loopback/link-local/cloud metadata), and honest `quote_kind=none` reporting on hosts without TPM/UEFI attestation.
- **Point 5 — Emergency Lockdown (`docs/POINT5-LOCKDOWN.md`):** XDP/TC egress drop latch, strict USB/Thunderbolt BadUSB composite-class fail-safe policy (`bDeviceClass=00` requires all interfaces to be HID and count-complete), broker freeze (`astraea-key-broker` + 15-char `/proc/*/comm` truncation match `astraea-key-bro`), and latched operator clear.

### Branding, Packaging & Audit Hardening
- Bumped product release to **GeDefense V6 (`6.0.0`, stable channel)** across Go Control (`6.0.0`), Access Gateway (`6.0.0-access`), Rust Workspace (`6.0.0`), AstraeaOS integration contract, packaging scripts, CI workflows, and dashboard branding (`LINUX DEFENSE // V6`).
- Fixed audit findings in composite BadUSB classification (`rust/gedefense-core/src/lockdown_usb.rs`), 15-byte Linux `comm` broker matching (`rust/gedefense-core/src/lockdown_brokers.rs`), Witness SSRF/DNS-rebinding validation (`control/witness_settings.go`, `control/witness_client.go`), loader environment variable filtering and strict UID resolution in `gedefense-cell-helper`, and aligned `scripts/validate-installed-linux-host.sh` `parser-inputs` ownership check (`gedefense:gedefense:730`) with the runtime helper contract.

## 5.2.0 — 2026-11-14 — Security Release

The independent deep audit **VGT-AUDIT-20261114-GD51** of 5.1.0-beta.3 reported
**36 findings in six attack chains** and blocked the 5.1.0-beta.3 release gate.
5.2.0 fixes all 36 findings. The changes are deliberately fail-closed and may
require explicit operator action during an upgrade.

### Fixed findings

- **Installer and supply chain (FIND-001 – FIND-007):** desktop and server
  OneClick installers verify the Ed25519 release signature and the payload hash
  before extraction or any state change, and the server installer runs the
  release-trust check before it touches state; state and secret paths keep their
  documented ownership/modes with atomic `0600` files instead of predictable
  temp paths; the release-toolchain gate, the SCA status derivation, the
  canonical signed GeoIP sidecar contract and the release-key rotation are
  enforced (fail closed) instead of being reported optimistically.
- **Boot attestation (FIND-008):** the AstraeaOS boot-trust probe no longer
  derives a positive claim from the JSON shape alone; it requires the detached
  Ed25519 signature over the attestation document, the live TPM2 PCR values
  against the pinned policy key and the signed fs-verity manifest.
- **Gateway and authentication (FIND-009 – FIND-012):** the privileged
  set-password helper keeps interactive sudo/polkit re-authentication and
  requires the current operator password (step-up); password verification runs
  behind a process-wide Argon2id admission gate with backpressure instead of
  unbounded concurrent KDF allocations; session rotation no longer leaks
  registry aliases; the anonymous `/gateway/version` build surface is retired
  and answered as a plain 404 while `/gateway/livez` stays the only anonymous
  health answer.
- **Policy, forensics and storage (FIND-013 – FIND-017):** an unverifiable
  signed policy is quarantined unmodified and is never re-signed by an
  automatic path - promotion is refused until an explicit operator recovery;
  blocker evaluation and reporting are no longer suppressed when Auto-Degrade
  is disabled; operational histories and runtime settings are read through
  strict AEAD/HistoryMAC (structurally valid plaintext is refused rather than
  migrated); the interrupted-rotation marker is authenticated with the node
  storage key; incremental ledger verification stays consistent under
  concurrent appends and no longer quarantines a valid chain.
- **API and L7 (FIND-018 – FIND-022):** allowlist removal decodes the request
  body once; the replay guard stays available under cache pressure without
  forgetting replays inside the window and the trust-fabric data race is
  closed; the inline admission slot bounds the inspection engine instead of the
  upstream; static-asset reads draw from a separate finite per-IP budget
  instead of a blanket exemption; an unconfigured TLS hostname policy is
  reported as disabled instead of silently inactive, and the reserved L7
  self-test path requires the process-local ephemeral token instead of the
  historical static header.
- **Feeds and Airlock (FIND-023 – FIND-024):** the persisted
  threat-intelligence state carries an authenticated envelope (Ed25519 or
  detached signed manifest anchor) and is rebuilt in memory when unverifiable;
  Airlock inspection is bound to the staging root, refuses symlinks and
  traversal, and scans beyond the former 64 KiB sample.
- **XDR, self-protection, RASP, behavior, FIM and response (FIND-025 – FIND-031):**
  a mismatch on the product's own artifacts is no longer downgraded to
  alert-only - it is `XDR.SELF_TAMPER` with a release-blocking degradation
  unless a verified signed update window covers the exact new bytes, while kill
  eligibility stays off; the RASP debugger exemption is bound to root plus the
  signed system binary; a manipulated behavior profile is never overwritten and
  Persist stays fail-closed until an operator resets the model; the hardening
  posture consumes the FIM `VERIFIED` contract; response capacity counts active
  containments only, so sequential containments no longer lock a host out; the
  mitigation guard no longer reports a revert that never happened, attributes
  only typed previous values and re-asserts an adopted mitigation; Gaia Cell
  identity is stable across listings and Titan sensor restarts use a mandatory
  backoff.
- **Desktop tray (FIND-032):** control-plane payloads are rendered as plain text
  in the Qt flyout and tray tooltip, so `<b>`, `<img>` and `<a>` cannot inject
  rich text.
- **Rust core (FIND-033 – FIND-036):** the user scan socket accepts only plain
  path components inside the browser quarantine directory and reopens the file
  beneath an anchor; the privileged control socket uses the hardened binder
  (symlink refusal, owning-group and "other" permission check) and the IPC
  timestamp window closes the replay gap; a copy-only quarantine removes the
  source as its commit point and fails the transaction when it cannot, restore
  never reproduces setuid/setgid/sticky bits, and a FIFO is refused instead of
  blocking the IPC loop; unknown canary accessors are encoded as `u32::MAX`
  instead of being attributed to UID 0.
- **eBPF data plane (FIND-036):** the producer flushes at most 255 packets per
  batch so every wire counter stays exact, emits mixed TCP/non-TCP aggregates
  with the explicit neutral marker (`protocol = 0`, `tcp_flags = 0`) instead of
  inheriting an unrelated packet label, and the LSM policy walk covers the full
  cgroup-v2 ancestry so a policy on a Gaia Cell cgroup reaches descendant leaf
  cgroups.

### Behavior changes and upgrade notes

- **Policy tamper is fail-closed and never self-healing:** an unverifiable
  policy document is quarantined unmodified, the confirmed kernel enforcement is
  retained, and nothing re-signs the document. Only an explicit operator
  recovery (investigate the document and its forensic copy, then re-establish
  the signed policy via the documented `RETURN:OBSERVE` transition) clears the
  quarantine; automatic promotion stays blocked until then.
- **Strict storage AEAD:** legacy plaintext operational histories are refused
  with an explicit error instead of being migrated. There is no automatic
  plaintext-to-ciphertext upgrade path for those documents.
- **Step-up password change:** changing the gateway operator password now
  requires the current password and an interactive sudo/polkit
  re-authentication; the former `NOPASSWD` rule for the helper is gone.
- **Authenticated rotation marker:** an unauthenticated rotation marker written
  by an older version is refused; an interrupted evidence rotation requires
  out-of-band verification/operator action before the next start completes it.
- **Self-test token:** external scripts that used the former static self-test
  header value are rejected; the reserved path is admitted only for the owning
  process with its ephemeral token.
- **`GET /gateway/version` is removed** and answers 404. Build information is
  available only through authenticated session surfaces; `/gateway/livez` stays
  a minimal `{"ok":true}`.
- **Boot trust must be provisioned:** without the pinned Ed25519 attestation/TPM
  keys and the signed fs-verity manifest, boot trust reports
  `NOT_AVAILABLE`/`WARNING` - never a positive verdict. Install the AstraeaOS
  attestation producer and its pinned trust anchors before evaluating boot
  trust.
- **GeoIP is verified at load:** the dataset must match the canonical
  `vgt.gedefense.geoip-integrity.v1` sidecar and, in signed deployments, its
  Ed25519 signature. A missing or mismatching sidecar makes the resolver
  unavailable (fail-closed); re-generate and re-sign the dataset with
  `scripts/update-geoip-db.py` instead of copying a CSV.
- **eBPF object and Rust core share one wire contract** (batch ≤ 255, explicit
  neutral marker); they must be upgraded together from the same release.
- **systemd:** the shipped units keep `ProtectSystem=strict`, `ReadOnlyPaths`
  and only the documented `ReadWritePaths` (e.g. `/run/gedefense`,
  `/run/vgt-gedefense-l7`, `/sys/fs/cgroup/vgt-cells`,
  `/etc/vgt/gedefense-access`). An in-place upgrade requires the matching unit
  files and `systemctl daemon-reload`.
- **Carry-over fix — gateway password migration under the sandbox:** the
  `gedefense-access` unit no longer pins `/etc/vgt/gedefense-access` read-only.
  That directory is a documented `ReadWritePaths` entry, so a legacy PBKDF2
  record is atomically replaced with Argon2id after the first successful login.
  `ProtectSystem=strict` and the read-only release tree are unchanged; no other
  sandbox directive is relaxed.
- **Release toolchain host:** the release validation expects Node.js 22.16.0 and
  Go 1.27.3; an older host toolchain is refused by the gate.

### Verification

- Regression tests for the findings were added for every group: Go control,
  Go gateway, Rust core/eBPF, the Qt tray offscreen render harness, and the
  Python/shell release tests. The release runner `scripts/tests/run_release_tests.sh`
  covers the offline signing rehearsal, anti-rollback/floor checks, the
  installer FIND-003 gate and the shell regression tests; its SKIP contract
  reports missing git metadata or prebuilt binaries explicitly and never as
  PASS.
- Executable test evidence, counts and per-finding acceptance results are
  maintained by the release lead in the audit deliverable/security report; this
  changelog does not restate unverified figures.
- Live TPM2/TPM hardware, fs-verity, the target-kernel eBPF verifier and the
  offline SCA scanners are **NOT_TESTED/BLOCKED in this environment**. They
  remain mandatory target-host qualification items and are not claimed as
  passed here.

### Known residual risks

- A quarantine of a file that lives on a path the service can read but not
  modify (`ProtectSystem=strict`, `ReadOnlyPaths`, read-only mounts) cannot
  remove the source. The transaction aborts fail-closed with an explicit error
  and the control plane must not record success while the object stays in
  place; such files need an operator with write access.
- The bounded replay guard keeps a full cache available, but an attacker who
  spends more than `maxEntries + maxRetained` distinct identifiers inside one
  replay window can push the oldest fingerprint out of the retained table. The
  residual is bounded by the window and the per-scope quota.
- The 70 VGT-100 controls that were already `NOT_TESTED` in the previous
  checkpoint remain open; see `SECURITY.md` and `docs/audits/PRODUCTION-BETA-GATE.md`.

## 5.1.0-beta.3 - 2026-10-29 - Feed self-healing, CVE-2026-98432 response and mitigation hardening

- Threat-intelligence feed signing self-heals the documented bootstrap case: with `feeds.local_signing=true`, an operator key and no pinned public key, the local key is pinned via a rotation-safe self-heal marker; a changed key with an old marker fails closed and requires an explicit pin.
- CVE-2026-98432 (`ipv4: free inet_opt and ireq_opt after an RCU grace period`) added to the kernel advisory catalogue with Debian fixed builds, the Ubuntu HWE "known unfixed through 7.0.0-42" bound, MPTCP/TCP listener probes and a managed MPTCP mitigation.
- Mitigation guard no longer treats a permission-limited runtime probe (`EACCES` on a root-owned socket) as a host regression; unobservable probes are logged and do not auto-revert a valid mitigation.
- Mitigation guard now adopts a second reachable, catalogue-managed control (MPTCP) and re-asserts it on every watch cycle; the privileged core exposes a typed MPTCP sysctl allowlist.
- Permission-limited health probes are surfaced as `UNOBSERVED` warnings in the mitigation status/event stream instead of being silently skipped.
- Version, control/gateway/core binaries, Rust crate metadata, installer headers, packaging and integration contracts aligned to 5.1.0-beta.3.

## 5.1.0-beta.2 - 2026-10-27 - Security hardening for CMS bridge and L7

- Trusted editor exception narrowed to exact VGT preview/save surfaces; only the XSS finding family is suppressed, while SQLi/LFI/PHP-tag and all other pattern families remain active.
- Master leases no longer bypass sensitive-route rate limits; the configured relaxed CMS client budget is applied.
- Revocation is persisted across control restarts; loopback master leases, oversized events/leases/profiles and fail-open bridge settings are rejected.
- WordPress bridge now requires an unlocked ThroneGuard master session, strong distinct wp-config salts, emits logout revocation and rejects loopback master events.
- Installer: access directories created before secrets/TLS, python3 before trust verification, strict prebuilt/source-signed trust modes, corrected rollback ownership.
- ALPHA bridge remains non-production; read SECURITY.md and CHANGELOG.md.


## 5.1.0-beta.1 - 2026-10-27 - CMS Defense & encrypted WordPress bridge (Alpha)

### Added

- CMS detection for WordPress, Joomla!, TYPO3 and Laravel with a dedicated **CMS Defense** dashboard view.
- Per-operator CMS relaxation policy for static assets and CMS administration paths.
- Encrypted WordPress bridge (alpha): Linux key generation, WordPress AES-256-GCM secret-at-rest, authenticated records through the existing PHP log, two-hour IP/host-bound leases, API status and revoke.
- Trusted ThroneGuard editor handling: verified master write surfaces skip only the L7 content-pattern detector for legitimate builder previews/page saves; protocol, encoding, upload, SSRF and response checks remain active.
- Regression tests for PHP-log parsing, encrypted lease/tamper handling, CMS detection, rate-limiter exemptions and trusted-editor behavior.

### Changed

- WordPress admin assets/loaders no longer consume the dynamic L7 client bucket.
- Full-stack installer: bounded Python replacement for large release blobs (ARG_MAX), correct gateway password/session-key ownership, and release context in the embedded installer.
- Linux product version 5.1.0-beta.1; gateway, feeds User-Agent, packaging, tray metadata and installer version aligned.
- README ecosystem links to GeDefense WP: https://github.com/visiongaiatechnology/gedefensewp

### Security

- **ALPHA TEST:** the GeDefense WP ↔ Linux bridge is not production-ready. The shared secret means a fully compromised WordPress can forge bridge records. Mitigations are a two-hour TTL, IP/host binding, bounded lease acceptance, read-only log consumption and a content-pattern skip only on verified admin write surfaces. WAF and kernel enforcement are not disabled. Do not deploy this bridge in unsupervised production.

### Validation

- Full Go control suite with testdata: PASS.
- Focused CMS/bridge/L7 tests: PASS.
- Encrypted lease end-to-end test and live server acceptance: PASS; test records removed.


All notable public changes to GeDefense Linux. The project is a beta; entries
describe verified source changes, not a production certification.

## 5.0.0-beta.2-hotfix6 - 2026-10-27 - Inner installer release context

- Fixed the source OneClick installer handoff to its embedded full-stack
  installer. The inner header was generated with unresolved
  `__RELEASE_PUBKEY_HEX__`, `__RELEASE_INDEX_B64__`, `__RELEASE_VERIFIER_B64__`
  and `__RELEASE_TRUST_MODE__` placeholders, so a real install stopped after the
  bootstrap gates with "Installer wurde ohne signierten Release-Kontext
  gebaut".
- The bootstrap now substitutes the already-rendered release context into the
  inner header and fails closed if any release or payload placeholder remains.
- Includes all hotfix2–5 content: Entenprise mascot and READMEs, installer
  checksum/test-isolation corrections, L7 POST gate fix and WordPress admin
  client-rate-limit correction. README installer links target this tag.

## 5.0.0-beta.2-hotfix5 - 2026-10-27 - WordPress admin rate-limit and clean release

- Fixed aggressive `L7.RATE_LIMIT.CLIENT` blocks on normal WordPress admin
  traffic. Static assets under `/storage/`, `/wp-content/` and `/wp-includes/`,
  common static extensions and the WordPress admin loader endpoints
  (`load-styles.php`, `load-scripts.php`) no longer consume the dynamic client
  token bucket. State-changing POST/PUT/PATCH/DELETE and dynamic reads remain
  rate-limited.
- Added regression coverage proving a burst of media/asset reads cannot exhaust
  the bucket, while the next dynamic POST is allowed and the following one is
  still rate-limited.
- This fixes media-heavy page editing where the editor's asset burst exhausted
  the client bucket before preview/save requests, producing 403 responses and
  `request rejected` on `/wp-admin/post.php`.
- Includes all previous hotfix2–4 content: Entenprise mascot and READMEs,
  installer checksum correction and test isolation. README installer links now
  target this clean release tag.

## 5.0.0-beta.2-hotfix4 - 2026-10-27 - Installer test isolation on installed hosts

- Isolated the default dashboard credential path from the Go test suite. Tests
  constructing `defaultConfig()` previously inherited the live host token path;
  on a host with an existing installation the authenticated API tests then read
  the production token and failed with 401, which made the OneClick installer
  fail closed before upgrading.
- The test binary now uses an absolute, non-existent `/tmp` token path by
  default, while production still uses `/var/lib/vgt/gedefense/dashboard.token`
  and explicit token-rotation tests keep their own temp file. This is a
  test-isolation correction, not a production authorization change.
- Verified the full control suite on the target reference host without
  filesystem masking: PASS (117.965 s).
- Updated README installer links to this release tag. No product, L7, gateway,
  UI or documentation content changed relative to hotfix3.

## 5.0.0-beta.2-hotfix3 - 2026-10-27 - Clean release build correction

- Corrected the pinned Go 1.27.3 linux-amd64 checksum in the source
  self-contained OneClick installer. The previous value did not match the
  official immutable archive (official SHA-256:
  `65efbc80fdc1fa2cd2631cad5b481777a68e8725f34e89f50fc6ac714e379b40`), so a
  clean install failed closed after downloading the toolchain.
- Updated every README installer link to this corrected release tag. No
  application, L7, gateway, UI or documentation content changed relative to
  hotfix2.

## 5.0.0-beta.2-hotfix2 - 2026-10-27 - Entenprise release, L7 gate fix, clean docs

- Fixed a false-positive `L7.HTTP.DUPLICATE_CONTENT_LENGTH` block on every
  normal POST body handled by the inline L7 edge. Go's server-side parser
  retains an incoming `Content-Length` in `Request.Header`; the edge forwarded
  that header and appended a second framing header, so the request-smuggling
  detector correctly rejected the resulting duplicate — but the duplicate was
  generated by GeDefense itself.
- The edge now synthesizes a `Content-Length` header only when the request does
  not already expose one, preserving request-smuggling detection while allowing
  ordinary POST requests (including WordPress login forms) to reach the
  upstream.
- Added regression coverage proving a normal body request passes the edge in
  block mode and reaches the upstream without being counted as a security
  block.
- Added the official **Sir Du / Entenprise** mascot to the gateway login page as
  an embedded, self-hosted asset with a descriptive alternative text, an
  Entenprise signature caption, responsive composition and zero external
  runtime assets.
- Unified the public product line to **Linux Security Fabric - Your Entenprise
  System** in all four READMEs.
- Removed the obsolete 5.0.0-beta.2 critical security advisory and the historical
  4.x caution block from all four READMEs; the current beta guidance remains.
- Restored the same "Real Security, Many Feathers" image under the language
  selector in every README, preserving the English source image URL.
- Updated installer references to the clean `v5.0.0-beta.2-hotfix2` release.

## 5.0.0-beta.2-hotfix1 - 2026-10-25 - Version labels and UI branding

- Corrected the README version/status badges from `5.0.0-beta.1` to
  `5.0.0-beta.2` in English, German, Russian and Simplified Chinese.
- Corrected the control-plane dashboard sidebar label from `LINUX DEFENSE // V4`
  to `LINUX DEFENSE // V5` in the shell and in all four UI catalogues.
- Rebuilt the signed OneClick installer from this corrective tag. No runtime
  protection logic changed relative to 5.0.0-beta.2.

## 5.0.0-beta.2 - 2026-10-25 - Hotfixes 1–9 consolidated

### Added

- **Real deception canaries:** the privileged Rust core deploys root-owned
  decoy files inside a dedicated jail (fd-relative path validation, atomic
  O_EXCL/rename, identity verification, manifest recovery), watches them with a
  bounded fanotify permission-class sensor and exposes bounded events over the
  authenticated IPC channel. The control plane turns unauthorized access into an
  incident and a reversible, TTL-bound response automatically. The core ignores
  its own deployment and identity-verification opens.
- **Signed threat-feed pipeline:** `feeds.local_signing`, `signing_key_file` and
  `snapshot_dir` plus `--init-feed-signing`; exact-byte snapshots, detached
  Ed25519 manifest, pinned public key, TTL and anti-rollback checks, `file://`
  snapshot fetch and verified kernel application. Feed-generated blocks are
  republished after release reconciliation and control-plane restarts.
- **L7 inline producer support:** real Unix-socket producer traffic is
  first-class; aggregated request/finding/blocked counters, producer and traffic
  path attachment/verification flags, explicit header limits, hop-by-hop header
  stripping and end-to-end tests for benign traffic and SQLi/XSS/LFI/command
  injection.
- **Truthful protection status:** `protection.effective`, `level`, `domains`
  and `gaps` are derived from kernel, XDR, core, Kinetic, L7 and evidence
  enforcement. The dashboard only claims full protection when every layer
  enforces.
- **Release/integrity maintenance:** FIM release rebaseline limited to the
  release root and the deployed unit/configuration allowlist; Titan finding
  acceptance for rebaselined paths; startup self-check status API
  (`GET /api/v1/startup`); local cgroup-v2 Gaia-Cells registry; operator-signed
  local boot-trust baseline; `scripts/post-update-rebaseline.sh`.
- **Ubuntu boot evidence:** the versioned `/boot/vmlinuz-<release>` image is
  read for the local boot-trust baseline.

### Fixed

- XDR could silently fall back to `observe` because the engine cached its
  startup mode and its status refresh overwrote the release-owned mode. The
  release mode is now the single owner (`F-HOTFIX-5`).
- Canary deployment previously ran with the unprivileged control identity and
  could not write host paths; canaries are now deployed by the privileged core.
- Canary staging files could remain in the canary root after an existing
  identical decoy was re-deployed; staging is removed on every outcome.
- Fanotify canary events generated by the core's own decoy deployment could
  freeze the core; self-PID events are ignored.
- Feed-generated kernel blocks disappeared on every release reconciliation or
  restart; a reconcile hook and startup republication now restore them.
- The L7 enforcement scope was limited to one legacy PHP rule; the unchanged
  legacy singleton is migrated to the full non-alert-only built-in rule set.
- The dashboard inferred "full protection" from the release phase alone; the
  backend now publishes the effective per-domain state.
- FIM reported `TAMPERED` after an authorized release update because unit files
  and configuration were outside the rebaseline scope; the release scope now
  includes the shipped systemd units.
- Boot-trust evidence was unavailable on Ubuntu because only
  `/boot/vmlinuz-linux*` was considered; the versioned image is now read.
- Package-integrity and Gaia-Cells modules now report honest
  unsupported/fallback states on hosts without pacman or the AstraeaOS runtime
  instead of a misleading red or disabled state.

### Changed

- Protection status, startup self-check and L7 attachment semantics are exposed
  as bounded JSON fields for the dashboard and API consumers.
- Local Gaia-Cells fallback uses `/sys/fs/cgroup/vgt-cells`; the control unit
  creates and delegates that subtree.
- Version `5.0.0-beta.2` is the central version for control, gateway, Rust
  workspace, packaging, AstraeaOS contract, desktop tray, READMEs and the
  one-click installer.
- Public release signing for this release uses a freshly generated Ed25519 key;
  the public key and fingerprint are published in `docs/security/RELEASE-KEYS.md`.

### Validation

- Go control suite: `go test ./...` PASS.
- Rust core/workspace: `cargo test -p gedefense-core` PASS (40 tests).
- UI catalog parity: German, English, Russian and Simplified Chinese (zh-CN)
  define the same keys and interpolation placeholders; desktop tray `.ts`
  catalogs complete.
- Installer: signed payload and index, self-test and payload verification PASS.

### Known limitations

- Public-CA, RFC3161 timestamp, CRL/OCSP, externally anchored anti-rollback and
  a public CA for feed authenticity remain outside this beta. Feed authenticity
  is operator-provisioned with a local Ed25519 key.
- The beta is for test and qualification hosts; kernel/NIC/XDP qualification is
  host-specific.

## 5.0.0-beta.1 - 2026-10-23 - Titan Ingress Defense & V5 Beta

- Titan trust engine (AUTHORIZED/TOLERATED/UNEXPECTED/COMPROMISED) with
  OBSERVE/CONTAIN/STRICT policy, bounded inotify sensor, FIM/package ownership
  evidence and reversible quarantine-only containment.
- Native L7 application-security plane, encrypted evidence ledger, reversible
  hardening and the Security Fabric control plane.
- Signed release/index and installer verification, archive leak gates, feed
  signing support, mandatory L7 peer credentials and fail-closed policy startup.
- Public beta only; external release trust anchors remain outstanding.

## 4.0.1 - Universal Linux Release

- Distribution-aware installer and service integration for Debian/Ubuntu,
  Fedora/RHEL, Arch and openSUSE; native L7 plane and encrypted evidence state.

## 4.0.0-beta.1

- V4 security fabric: Rust eBPF/XDP data plane, Go control plane, XDR,
  encrypted evidence and reversible hardening.
