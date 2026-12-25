# `internal/xdr/sensors`

Layer-3-Paket für eigenständige XDR-Sensoren, Malware-Inspektion (Airlock) und schmale Policy-/Inode-Klassifizierer (Welle 4 / XDR).

- **Abhängigkeiten (nur abwärts L1/L2):** `internal/coreipc`, `internal/secguard`, `internal/settings`. Keine L3-Peer-Importe (`l7`, `styx`, `kinetic`, `titan`, `xdr/core`), kein Root.
- **Inhalt (XDR-S1):**
  - `airlock.go` + `airlock_scan.go` (Split, beide ≤500 Z.), `airlock_html_event.go`, `airlock_request_body.go`
  - `bpfguard_policy.go`, `bpfguard_inode_{linux,other}.go`
  - `credguard_policy.go`
  - `ransom_proc.go`
- **Root-Rest:** `control/xdr_sensors_compat.go` (pure Fassade ohne Root-Outbound-Kanten).
