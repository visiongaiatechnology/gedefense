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

---

## 3. Methodik, Konkurrenz-Konfiguration & Berechnungsformel (`In-Scope Efficacy`)

### A. Exakte Konfiguration der getesteten Wettbewerber (Out-of-the-Box-Standardpakete)
Alle Vergleichssysteme wurden mit ihren **offiziellen Standardpaketen und Default-Regelsätzen ohne manuelles Regel-Tuning** gegen dieselbe Ziel-VM (`Ubuntu 24.04`, `NGINX + PHP 8.3-FPM`) gemessen:
- **ModSecurity (`3.0.12`) + OWASP CRS (`3.3.5-2`):** Ubuntu-24.04-Standardpaket `libnginx-mod-http-modsecurity` + `modsecurity-crs 3.3.5-2` (`SecRuleEngine On`, Paranoia Level 1 Standard, **keine** manuell nachgezogenen CRS-4.x-Pakete oder eigene FP-Ausnahmen). Die `23,40 %` GoTestWAF-False-Positives stammen direkt aus diesem Standard-Regelsatz.
- **Chaitin SafeLine CE (`9.4.7`):** Offizielles Community-Edition-Docker-Setup mit Standard-Erkennungspolicies (Proxy auf `:80 -> 192.168.56.50:8080`).
- **Suricata (`8.0.8`):** OISF-PPA-Stable-Paket mit `suricata-update` (ET Open Ruleset, 53.740 aktive Regeln auf `eth1`).
- **Cilium Tetragon (`v1.8.0`), ClamAV (`1.5.5`, On-Access `clamonacc`), Fail2Ban (`v1.0.2`):** Standard-Daemon-Konfiguration.
- **Wazuh (`v4.14.11`) + `auditd 3.1.2`:** Offizielles `packages.wazuh.com/4.x`-Manager-Paket + Ubuntu `auditd` ohne manuelle Custom-Rules.
- **CrowdSec (`v1.8.3`):** Offizielles `install.crowdsec.net`-Paket mit `crowdsec-firewall-bouncer-iptables 0.0.38`, `crowdsec-nginx-bouncer 1.2.2` und Standard-Collections (`crowdsecurity/nginx`, `http-cve`, `base-http-scenarios`), ohne AppSec-WAF-Tuning.

### B. GoTestWAF-Transparenz & Kalibrierungshinweis
**Wallarm GoTestWAF** ist ein externes Open-Source-Testkorpus. **Wichtige Einschränkung:** Die L7-WAF-Detektoren in GeDefense `6.4.3` wurden gezielt anhand der GoTestWAF-Testfälle kalibriert (es wurde kein separates, ungesehenes Hold-out-WAF-Korpus gegengetestet). Die `89,93 %` TP bei `0,00 %` FP zeigen daher, dass die Kalibrierung wirkt, ersetzen aber noch keine Validierung gegen ein unabhängiges Hold-out-Korpus.

### C. Berechnungsformel für `Scope Coverage` vs. `In-Scope Efficacy`
- **`Scope (%)`** (`scope_coverage_pct`) misst den Anteil der implementierten **Einzel-Sub-Capabilities** (z. B. ob Anti-Spyware `S16–S20` oder bestimmte XDR-Checks vorhanden sind → `81,8 %` bei Wazuh, `90,9 %` bei OSS-Stack).
- **`In-Scope Efficacy`** (`in_scope_efficacy`) renormalisiert dagegen die Domänengewichte `w_d` (`hardred-waf=0.20`, `hardred-netids=0.15`, `hardred-endpoint=0.28`, `hardred-antispyware=0.20`, `hardred-malware=0.07`, `hardred-compliance=0.10`) ausschließlich über die Domänen mit `scope_status == "IN_SCOPE"`:

$$\text{In-Scope Eff.} = \frac{\sum_{d \in \text{IN\_SCOPE}} w_d \cdot \text{Score}_d}{\sum_{d \in \text{IN\_SCOPE}} w_d}$$

- Bei **Wazuh**, **OSS-Stack** und **OSS + SafeLine** stehen alle 6 Domänen auf `IN_SCOPE` (da in jeder Domäne mindestens eine Teilkomponente/Decoder vorhanden ist) → Nenner `= 1,00` → **`In-Scope Eff.` = `A1`**.
- Bei **SafeLine CE** sind `4/6` Domänen `IN_SCOPE` (ohne `endpoint` `0,28` und `antispyware` `0,20` → Gewichtssumme `0,52`, `29,53 / 0,52 = 56,79`); in `A1` fließen die `NOT_IN_SCOPE`-Domänen weiterhin mit den gemessenen Ubuntu-VM-Werten ein (`0,28×16,96 + 0,20×7,50 = 6,25` → `29,53 + 6,25 = 35,78`).
- Bei **CrowdSec** sind `3/6` Domänen `IN_SCOPE` (ohne `endpoint` `0,28`, `antispyware` `0,20` und `malware` `0,07` → Gewichtssumme `0,45` → `(0,20×7,50 + 0,15×7,50 + 0,10×73,00) / 0,45 = 22,06`).
