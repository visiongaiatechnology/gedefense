# `internal/l7`

Layer-3-Paket für GeDefense Native Application Defense / L7-WAF, TLS/SNI/JA3-Inspektion, Inline-Edge-Proxy, Inspection-Unix-Socket-Service, Upstream-Watchdog, Web-Surface-Discovery und Self-Test (Welle 4 / L7).

- **Zweck:** Stdlib-only, panikfreier, ressourcenbegrenzter L7-Kern ohne statische Regex-Kompilierung oder Fatal-Exit (geprüft durch `scripts/audit/01_shell_and_secret_hygiene.sh`).
- **Abhängigkeiten (nur abwärts L1/L2):** `internal/config`, `internal/secguard`, `internal/settings`, `internal/state`. Keine L3-Peer-Importe (`kinetic`, `styx`, `titan`), kein Root.
- **Ports (`ports.go`):** `AirlockInspector`, `CMSAdapter`, `XDRSink`, `StateHost`, `EngineDeps` (`ReleaseStatus`, `EgressClassifier`, `SelfCronMatcher`, `IsScriptableExt`). `SensorCoverage`/`Coverage*` werden lokal gespiegelt und in Root (`control/l7_integration.go`) 1:1 nach `internal/kinetic` konvertiert.
- **Root-Rest:** `control/l7_integration.go` (Config-Snippet-Generator + Host-Adapter + `isSensitiveSSRFHost`), `control/l7_integration_api.go` (HTTP-Handler), `control/l7_compat.go` (pure Fassade ohne Root-Outbound-Kanten), `control/l7_compat_test.go` (Test-only-Fassade).
- **Dateien:** 34 Prod-Dateien (inkl. `testhooks.go`), **alle ≤ 500 Zeilen** (Splits für `detectors`, `tls`, `edge`, `server`); 3 verschobene reine Testdateien (`l7_discovery_test.go`, `l7_hardening_m4_test.go`, `l7_rate_limit_test.go`) plus `testhelpers_test.go` und `race_{enabled,disabled}_test.go`.
