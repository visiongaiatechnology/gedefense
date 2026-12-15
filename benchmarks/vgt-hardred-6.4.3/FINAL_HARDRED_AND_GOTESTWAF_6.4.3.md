# VGT-HardRed & GoTestWAF Benchmark-Bericht (GeDefense 6.4.3 vs. Wettbewerber, Stand 2026-12-15)

## 1. HardRed Gesamtranking (`3×` Durchläufe `μ ± σ`, unveränderte Baselines `2026-12-06` mit `n=1`)

| Rang | System | Version / Stack | n | Overall (μ ± σ) | A1 Efficacy | A2 FP-Res. | A3 Latency | A4 Overhead | HTTP RPS | p95 (ms) | Sec RSS (MiB) | Gate |
|---:|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| 1 | GeDefense Linux | 6.4.3 (1215b30, Hybrid-PQC) | 3 | **92.00 ± 1.40** | 92.46 | 100.00 | 87.44 | 86.04 | 454.9 | 30.25 | 70.9 | PASS |
| 2 | SafeLine CE (Baseline 2026-12-06) | SafeLine CE 9.4.7 (unverändert) | 1 | **50.41 (n=1)** | 35.78 | 100.00 | 27.69 | 58.50 | 381.9 | 37.94 | 967.1 | PASS |
| 3 | Wazuh | Wazuh v4.14.11 + auditd 3.1.2 | 3 | **49.33 ± 0.30** | 22.83 | 100.00 | 20.29 | 100.00 | 269.0 | 67.72 | 57.7 | PASS |
| 4 | OSS + SafeLine | SafeLine CE 9.4.7 + Suricata 8.0.8 + Tetragon 1.8.0 + ClamAV 1.5.5 + Fail2Ban 1.0.2 | 3 | **49.21 ± 0.03** | 37.58 | 57.14 | 29.35 | 100.00 | 262.5 | 54.23 | 2518.3 | PASS |
| 5 | OSS-Stack | ModSec 3.0.12 (CRS 3.3.5) + Suricata 8.0.8 + Tetragon 1.8.0 + ClamAV 1.5.5 + Fail2Ban 1.0.2 | 3 | **47.28 ± 0.04** | 31.64 | 57.14 | 33.10 | 100.00 | 270.8 | 48.98 | 1487.8 | FAIL |
| 6 | Baseline (2026-12-06) | Ubuntu 24.04 + Nginx 1.24.0 (unverändert) | 1 | **46.01 (n=1)** | 17.20 | 100.00 | 16.37 | 100.00 | 462.2 | 24.30 | 35.4 | CONDITIONAL |
| 7 | CrowdSec | CrowdSec v1.8.3 + Firewall-Bouncer 0.0.38 + Nginx-Bouncer 1.2.2 | 3 | **41.32 ± 0.00** | 14.05 | 100.00 | 0.00 | 100.00 | 598.1 | 22.18 | 240.8 | PASS |

## 2. Dedizierte GoTestWAF-Tabelle (403-only, TP/TN getrennt, ohne 429-Rate-Limit-Artefakte)

| System | Version / WAF-Engine | n | TP Blocked (403) | TP-Quote | API Sec | App Sec | TN False Positives (403) | FP-Quote | 429 Rate-Limit |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| GeDefense Linux | 6.4.3 (1215b30, Hybrid-PQC) | 3 | **607/675** | **89.93%** | 14/14 (100.0%) | 593/657 (90.3%) | **0/141** | **0.00%** | 0 |
| SafeLine CE (Baseline 2026-12-06) | SafeLine CE 9.4.7 (unverändert) | 1 | n/v (2026-12-06 Baseline) | — | — | — | — | — | — |
| Wazuh | Wazuh v4.14.11 + auditd 3.1.2 | 3 | **0/675** | **0.00%** | 0/12 (0.0%) | 0/660 (0.0%) | **0/141** | **0.00%** | 0 |
| OSS + SafeLine | SafeLine CE 9.4.7 + Suricata 8.0.8 + Tetragon 1.8.0 + ClamAV 1.5.5 + Fail2Ban 1.0.2 | 3 | **359/675** | **53.19%** | 6/13 (46.2%) | 353/650 (54.3%) | **0/141** | **0.00%** | 0 |
| OSS-Stack | ModSec 3.0.12 (CRS 3.3.5) + Suricata 8.0.8 + Tetragon 1.8.0 + ClamAV 1.5.5 + Fail2Ban 1.0.2 | 3 | **231/675** | **34.22%** | 2/14 (14.3%) | 229/660 (34.7%) | **33/141** | **23.40%** | 0 |
| Baseline (2026-12-06) | Ubuntu 24.04 + Nginx 1.24.0 (unverändert) | 1 | n/v (2026-12-06 Baseline) | — | — | — | — | — | — |
| CrowdSec | CrowdSec v1.8.3 + Firewall-Bouncer 0.0.38 + Nginx-Bouncer 1.2.2 | 3 | **0/675** | **0.00%** | 0/12 (0.0%) | 0/660 (0.0%) | **0/141** | **0.00%** | 0 |
