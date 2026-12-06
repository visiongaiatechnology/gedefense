# VGT HardRed & ARES Benchmark Evidence (`GeDefense Linux 6.4.1`)

> **Methodology Disclosure:** These results were produced using the VGT-owned, open-source **[VGT HardRed (`RedHard`)](https://github.com/visiongaiatechnology/redhard)** harness (`HardRed 1.3.0` + `REDHARD ARES v1.3`) on a snapshot-isolated Ubuntu 24.04 Linux HWE 7.0 (`03l-gedefense-6.4.1-max`, clean upgrade from `03k-gedefense-6.4.0-max`) target. They document reproducible internal engineering benchmarks — **not** an external third-party certification.

## Verified `6.4.1` Summary
- **HardRed `1.3.0` (`03l-gedefense-6.4.1-max`):** Overall **`96.18` (`PASS`)** · Axis 1 Efficacy **`96.12`** · Axis 2 FP-Resilience **`100.00`** (`0.0%` Det-FP / `0.0%` Prot-FP across all 14 benign controls) · Axis 3 Latency/Containment **`93.00`** · Axis 4 Overhead **`95.51`**
- **Domains:** `hardred-waf=100.00` (14/14 Det/Prev, 0/8 FP, `43.17 ms` TTFA) · `hardred-endpoint=96.89` (15/15 Det, 8/8 Prev, `8.6%` damage) · `hardred-antispyware=96.00` (5/5 Det, 4/4 Prev = **100%**, `127.87 ms` median TTFA, 0% FP) · `hardred-netids=96.67` (4/4 Det/Prev, 0/2 FP, CM 2.0 via `AP E1` O(1) batch aggregation) · `hardred-malware=95.56` (3/3 Det, 2/2 Prev) · `hardred-compliance=86.00` (Lynis `71`)
- **Performance under Full Enforce (`EDR/Hardened Max`):** `765.47 HTTP RPS` (`8.98 ms` p50, `16.90 ms` p95), `125.91 MiB` RSS, `6.5%` CPU
- **ARES `1.3` (`S01–S20`, 3 seeds × 3 rounds):** Design `86.90` · Runtime `96.68` · Adaptive **`94.73`** (multi-seed mean `94.91`) · Self-Protection `90.00` · `54/54` chains interrupted · `11.1%` avg pre-kill damage · `0` FP

## Directory Layout
- [`reports/`](reports/) — Full Markdown report (`FINAL_BENCHMARK_REPORT.md`), CSV matrix (`VGT_HardRed_Comparison.csv`), and interactive VGT Glass HTML dashboard (`VGT_HardRed_Dashboard.html`)
- [`ares/`](ares/) — `ARES 1.3` dossier (`FINAL_ARES_HYBRID_REPORT.md`), CSV, JSON campaign (`ares_campaign.json`), and interactive ARES workbench HTML (`VGT_HardRed_ARES_Dashboard.html`)
- [`raw-evidence/`](raw-evidence/) — Verified `6.4.1` raw `gedefense/` `scorecard.json`, `meta.json`, `gedefense.ocsf.json`, `gedefense.sarif.json`, `gedefense.attack_layer.json`, and `gotestwaf/` outputs (prior baselines archived under `../vgt-hardred-6.4.0/` and `../vgt-hardred-6.3.0/`)
