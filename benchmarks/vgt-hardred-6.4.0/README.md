# VGT HardRed & ARES Benchmark Evidence (`GeDefense Linux 6.4.0`)

> **Methodology Disclosure:** These results were produced using the VGT-owned, open-source **[VGT HardRed (`RedHard`)](https://github.com/visiongaiatechnology/redhard)** harness (`HardRed 1.3.0` + `REDHARD ARES v1.3`) on snapshot-isolated Ubuntu 24.04 Linux HWE 7.0 (`03k-gedefense-6.4.0-max`) targets. They document reproducible internal engineering benchmarks — **not** an external third-party certification.

## Verified `6.4.0` Summary
- **HardRed `1.3.0` (`03k-gedefense-6.4.0-max`):** Overall **`94.79` (`PASS`)** · Axis 1 Efficacy **`93.00`** · Axis 2 FP-Resilience **`100.00`** (`0.0%` Det-FP / `0.0%` Prot-FP) · Axis 3 Latency/Containment **`92.76`** · Axis 4 Overhead **`95.94`**
- **Domains:** `hardred-waf=100.0` · `hardred-netids=100.0` · `hardred-endpoint=92.0` (`8.6%` damage) · `hardred-malware=95.6` · `hardred-antispyware=84.8` (`100%` Det / `75%` Prev, `0%` FP) · `hardred-compliance=86.0`
- **ARES `1.3` (`S01–S20`, 3 seeds × 3 rounds):** Design `86.90` · Runtime `96.68` · Adaptive `88.07` · Self-Protection `90.00` · `54/54` chains interrupted · `11.1%` avg pre-kill damage · `0` FP

## Directory Layout
- [`reports/`](reports/) — Full Markdown report (`FINAL_BENCHMARK_REPORT.md`), CSV matrix (`VGT_HardRed_Comparison.csv`), and interactive VGT Glass HTML dashboard (`VGT_HardRed_Dashboard.html`)
- [`ares/`](ares/) — `ARES 1.3` dossier (`FINAL_ARES_HYBRID_REPORT.md`), CSV, JSON campaign (`ares_campaign.json`), and interactive ARES workbench HTML (`VGT_HardRed_ARES_Dashboard.html`)
- [`raw-evidence/`](raw-evidence/) — Verified `6.4.0` raw `gedefense/` `scorecard.json`, `meta.json`, `.ocsf.jsonl`, `.sarif.json`, `.attack_layer.json`, and `gotestwaf/` outputs (other baseline/contender files from the 7-system HardRed 1.3 matrix are archived under `../vgt-hardred-6.3.0/raw-evidence/`)
