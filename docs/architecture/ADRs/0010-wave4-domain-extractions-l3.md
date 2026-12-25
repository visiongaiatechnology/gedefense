# ADR 0010 — Welle 4: Domänenextraktion in Layer 3 (`integrity`, `kinetic`, `styx`, `titan`, `l7`, `xdr`)

- **Status:** akzeptiert, umgesetzt (100 % DONE_VERIFIED)
- **Datum:** 2026-12-25
- **Commit-Reihe:** `fa03c10` … `007d9a6`

## Kontext

Nach Welle 3D (`1c6615e`, SCC `306/1605/135/163/178`, 30 Pakete / 13 L3) lagen die größten Laufzeitdomänen (Rest-Integrity, Kinetic, StyX, Titan, L7, XDR) weiterhin in `package main` (`control/`). Dadurch blieb die größte stark zusammenhängende Komponente (SCC) bei 163 Dateien, und Sicherheitsforscher mussten für isolierte Kernlogik den gesamten Composition Root lesen.

## Entscheidung

Die sechs verbliebenen Domänen werden über strikte Mini-Slices hinter schmalen Ports in Layer-3-Pakete unter `control/internal/` verschoben — **0 L3-Peer-Importe**, **0 Aufwärtsimporte**, **0 Root-Outbound-Kanten in Compat-Fassaden**:

1. **Rest-Integrity (`internal/integrity`):** `fa03c10` (I1 FIM/Chronos), `effa96b` (I2 BootTrust/Advisories), `105697f` (I3a Hardening/Sysctl), `da30e8e` (I3b Mitigation-Guard).
2. **Kinetic (`internal/kinetic`):** `7ab961e` (K1 Detektor/Rules/Eval), `39c07c3` (K2/K3a Response/XDR-Kontext).
3. **StyX (`internal/styx`):** `62a125a` (S1 Egress/Beacon), `4d117f1` (S2 Phase-2), `9e385a0` (S3 Syncer/Cgroup).
4. **Titan (`internal/titan/integrity`, `internal/titan/exec`):** `6136e92` (S1 Integrity), `e097651` (S2 Exec-Gate), `cf9faf9` (S3 Event-Parser).
5. **L7 (`internal/l7`):** `526c811` (34 Prod-Dateien inkl. `testhooks.go`, alle ≤ 500 Z., stdlib-only, panikfrei, ohne `regexp.MustCompile`/`log.Fatal`).
6. **XDR (`internal/xdr/sensors`, `internal/xdr/core`):** `09e4648` (S1 Sensoren/Airlock), `7e6ca42` (S2 DAG/Rules/Baseline), `57f1225` (S3 Log/Recovery/Archiv/Low-Slow), `007d9a6` (S4 DNS-Tunnelling).

## Konsequenzen (gemessen)

- **Pakete:** 30 → **38** (alle **21/21** vorab registrierten Layer-3-Pakete befüllt; 0 Verletzungen, 0 `unclassified`).
- **SCC (`depmatrix-after-w4-final.tsv`):** `306/1605/135/163/178` → **`226/1178/127/96/103`** (**−67 Dateien in der größten SCC**, exakt −50,0 % seit W2C `192`).
- **Qualität & Parität:** `internal-all` 32/32, `root-full` 36.150s, `control -race ./...` 38/38, `gateway -race ./...`, `security-audit.sh`, `check-doc-links.py` (148/524/0), `checksec-gate.sh` PASS; `gegencheck`-Parität vs. `6.4.5` mit 0 fehlenden Typen/Testfunktionen/JSON-Tags/Routen.
- **Boundary-Fix in S1:** `ClampScore` in `internal/xdr/sensors/ports.go` wurde durch `TestM13AirlockInspectsRawRequestBodyMarkers` auf `[0, 250]` (wie `internal/l7.ClampScore`) korrigiert.
