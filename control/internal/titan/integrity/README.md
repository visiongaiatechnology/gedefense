# `internal/titan/integrity`

Layer-3-Paket für GeDefense Titan Integrity (Welle 4 / Titan S1).

- **Zweck:** Trust-aware Integrity-/Ingress-Beobachtung (Linux-inotify), Autorisierungsleiter (Allowlist, FIM-Baseline, Paketdatenbank, Dev-Root, geschützte Pfade, temporale XDR-Korrelation), Response-/Containment-Politik, Release-Rebaseline-Akzeptanz sowie begrenztes Policy-/Journal-Persistieren.
- **Vertrauensgrenze:** Kein `os/exec`, keine Actor-Attribution, keine Löschoperationen. Paketbesitz wird ausschließlich schreibgeschützt und symlink-sicher aus `/var/lib/dpkg` bzw. `/var/lib/pacman` gelesen (RPM explizit `unavailable`). Fehlende Evidenz senkt Vertrauen.
- **Abhängigkeiten (nur abwärts L1/L2):** `internal/config`, `internal/evidence`, `internal/secguard`, `internal/state`. Keine L3-Peer-Importe, kein Root.
- **Ports (`ports.go`):** `BaselineLookup`, `PackageVerifier`, `ContextProvider`, `Containment`, `Observer`, `Deps` (`Evidence`, `Events`, `Now`).
- **Root-Rest:** `control/titan_api.go` (HTTP-Handler), `control/titan_integration.go` (Host-Adapter inkl. FIM-Baseline-Adapter), `control/titan_compat.go` (pure Fassade ohne Root-Outbound-Kanten).
- **Tests:** 25 verschobene Domänen-Tests in `*_test.go` (`helpers_test.go`, `trust_test.go`, `policy_test.go`, `journal_test.go`, `status_test.go`, `rebaseline_test.go`, `sensor_linux_test.go`, `package_linux_test.go`).
