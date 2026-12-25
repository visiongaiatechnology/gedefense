# `internal/xdr/core`

Layer-3-Paket für den eigenständigen XDR-Regel-, Baseline-, Attack-Story-DAG-, `/proc`-Sample- und System-Maintenance-Kern (Welle 4 / XDR-S2).

- **Abhängigkeiten (nur abwärts L1/L2):** `internal/coreipc`, `internal/settings`, `internal/state`. Keine L3-Peer-Importe (`feeds`, `l7`, `styx`, `kinetic`, `titan`, `xdr/sensors`), kein Root.
- **Ports (`ports.go`):** `ThreatMatcher` (`*feeds.ThreatIndex` erfüllt strukturell).
- **Dateien:** `types.go`, `dag.go`, `baseline.go`, `rules.go`, `linux.go`, `other.go`, `maintenance.go`, `panel_maintenance.go`, `systemd_services.go` (alle ≤500 Z.).
- **Root-Rest:** `control/xdr_core_compat.go` (pure Fassade ohne Root-Outbound-Kanten), `control/xdr_types_titan.go` (Titan-spezifische Status-Views).
