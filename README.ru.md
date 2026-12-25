<div align="center">

<img width="320" alt="GeDefense Linux 7.0.0 — Community Edition (CE)" src="docs/assets/vasiliedit.png" />

# VGT GeDefense Linux `7.0.0` (Public Beta) — *Community Edition (CE)*
### Локальная суверенная платформа безопасности Linux и защиты от шпионского ПО — Your Entenprise System 🦆

<sub><em>«Entenprise» — намеренная отсылка к талисману VGT Sir Quacksec; сама инженерия абсолютно серьёзна.</em></sub>

[![Version](https://img.shields.io/badge/Version-7.0.0-d4b47c?style=for-the-badge)](CHANGELOG.md)
[![Edition](https://img.shields.io/badge/Edition-Community_Edition_(CE)-8b5cf6?style=for-the-badge)](#14--лицензирование-и-редакции)
[![License](https://img.shields.io/badge/License-AGPL--3.0--only-2563eb?style=for-the-badge)](LICENSE)
[![HardRed 1.3](https://img.shields.io/badge/HardRed_1.3-95.09%2F100_PASS-10b981?style=for-the-badge)](benchmarks/vgt-hardred-7.0.0/)

<br />

🌐 **Languages / Sprachen / Языки / 语言:**  
[English](README.md) · [Deutsch](README.de.md) · **Русский** · [中文 (简体)](README.zh.md)

<br />

⬇️ **Официальные установщики v7.0.0, приложение и доказательства:**  
[**OneClick Installer (`.run`)**](https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/VGT_GeDefense_V6_7.0.0_OneClick.run) · [`.sha256`](https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/VGT_GeDefense_V6_7.0.0_OneClick.run.sha256) · [**Desktop Tray (`.run`)**](https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/GeDefense-7.0.0-Desktop-OneClick.run) · [`.sha256`](https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/GeDefense-7.0.0-Desktop-OneClick.run.sha256) · [**A/B Update (`.tar.gz`)**](https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/VGT_GeDefense_V6_7.0.0_AB-Update.tar.gz) · [`.sha256`](https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/VGT_GeDefense_V6_7.0.0_AB-Update.tar.gz.sha256) · [**Guardian App Alpha (`.apk`)**](https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/VGT_GeDefense_Guardian_0.1.0-alpha.1.apk) · [`.sha256`](https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/VGT_GeDefense_Guardian_0.1.0-alpha.1.apk.sha256) · [**Source (`.zip`)**](https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/VGT_GeDefense_V6_7.0.0_Source.zip) · [**Релиз v7.0.0**](https://github.com/visiongaiatechnology/gedefense/releases/tag/v7.0.0) · [**Бенчмарки (`7.0.0`)**](benchmarks/vgt-hardred-7.0.0/)

<br />

<img width="1280" alt="GeDefense V7.0.0 — Обзор Obsidian Champagne (2K UI Preview)" src="docs/assets/screenshots/01-overview-home.png" />

<table>
  <tr>
    <td width="50%"><img alt="GeDefense V7 — Матрица 18 модулей (2K UI Preview)" src="docs/assets/screenshots/02-overview-home-full.png" /></td>
    <td width="50%"><img alt="GeDefense V7 — Карта угроз Statistic (2K UI Preview)" src="docs/assets/screenshots/04-statistic-threat-map.png" /></td>
  </tr>
  <tr>
    <td width="50%"><img alt="GeDefense V7 — Галерея тем (2K UI Preview)" src="docs/assets/screenshots/07-welcome-gallery.png" /></td>
    <td width="50%"><img alt="GeDefense V7 — Страница входа (2K UI Preview)" src="docs/assets/screenshots/12-login-page.png" /></td>
  </tr>
</table>

<sub><em>UI Preview — снято в нативном 2560×1440 (2K QHD) в изолированной песочнице V7 с синтетической демо-телеметрией (без секретов). Дополнительная тема: <a href="docs/assets/screenshots/09-theme-amethyst-sovereign.png">Amethyst Sovereign (2K)</a>.</em></sub>

</div>

> [!IMPORTANT]
> **Новое приложение-компаньон — GeDefense Guardian (`0.1.0-alpha.1`, Android):**  
> V7.0.0 поставляется с отдельным **Android-приложением (только чтение, PQC-пиннинг)** без облака, Google Play Services и входящего порта на телефоне. Скачайте alpha-APK выше или перейдите к **[08 · GeDefense Guardian (Android Alpha)](#08--gedefense-guardian-android-alpha)**.

---

## 01 · Быстрая навигация

| Раздел | Содержание | Ссылка |
|---|---|---|
| 02 · **Обзор** | Суверенная платформа защиты Linux и проверка RedHard Pentester | [Обзор](#02--обзор) |
| 03 · **Что нового в V7.0.0** | Модульный DAG, Glass Amethyst UI, Preconfig, PQC, Guardian и Tray | [Нововведения](#03--что-нового-в-v700) |
| 04 · **Ключевые возможности** | XDP, L7 WAF, XDR, `AP-0`–`AP-9`, Evidence, Guardian и Tray | [Возможности](#04--ключевые-возможности) |
| 05 · **Архитектура безопасности** | Интерактивная диаграмма Mermaid и домены доверия | [Архитектура](#05--архитектура-безопасности) |
| 06 · **Бенчмарки** | HardRed `1.3` (`V7.0.0`: `95.09`, `n=1` + `6.4.3`: `92.00 ± 1.40`, `n=3`) и GoTestWAF | [Бенчмарки](#06--результаты-бенчмарков-vgt-hardred-13-и-gotestwaf) |
| 07 · **Верификация и целостность** | SHA-256 vs. гибридные PQC-подписи, SBOM и `VGT-100` | [Верификация](#07--верификация-тесты-и-целостность-релиза) |
| 08 · **Guardian App (Alpha)** | Загрузка APK, P2P-сопряжение и предупреждение безопасности | [Guardian Alpha](#08--gedefense-guardian-android-alpha) |
| 09 · **Установка** | `OneClick.run` и Desktop Tray `7.0.0` | [Установка](#09--установка) |
| 10 · **Настройка и работа** | `Observe` → `Canary` → `Enforce`, Preconfig и Dead-Man's-Switch | [Настройка](#10--настройка-и-эксплуатация) |
| 11 · **Модель безопасности и границы** | Доверие и честные ограничения V7.0.0 | [Модель](#11--модель-безопасности-и-ограничения) |
| 12 · **Ресурсы и экосистема** | Документация и кроссплатформенные репозитории | [Ресурсы](#12--документация-и-экосистема) |
| 13 · **История релизов** | Хронология (`v7.0.0` → `v6.0.0`) | [История](#13--история-релизов) |
| 14 · **Лицензирование** | **CE** (`AGPL-3.0-only`), **Business** и **Mil** | [Лицензии](#14--лицензирование-и-редакции) |
| 15 · **Сторонние компоненты** | Библиотеки и наборы данных | [Атрибуция](#15--сторонние-лицензии) |

---

## 02 · Обзор

**GeDefense Linux `7.0.0` (*Community Edition · CE*)** — это **локальная суверенная платформа безопасности Linux**, объединяющая eBPF/XDP-фильтрацию на уровне ядра (Rust), нативный Go L7 WAF, поведенческий XDR, 10-уровневую защиту от шпионского ПО (`AP-0`–`AP-9`, включая `S20`/`S21`), обратимое укрепление системы, постквантовую криптографию, P2P-отправитель **GeDefense Guardian** (только чтение) и подписанный Qt6 **Desktop Tray** — **без облачной панели управления**.

> [!IMPORTANT]
> **Статус Public Beta (`v7.0.0`) · Без внешнего аудита · Собственная эксплуатация (с `2026-11-26`):**  
> GeDefense Linux `7.0.0` является **Public Beta** и **не проходил независимый внешний аудит безопасности**. С версии `v6.3.0` (`2026-11-26`) система непрерывно работает на **собственных серверах VGT** (обновлена до **`v7.0.0` `2026-12-25`**). Установка стартует безопасно в режиме `observe`.

> [!WARNING]
> **Многократные проверки окружений и исходного кода через [VGT RedHard Pentester](https://github.com/visiongaiatechnology/redhardpentester):**  
> Перед релизом V7.0.0 версии `6.4.x` / `6.4.5` и исходники V7 многократно тестировались с помощью **[VGT RedHard Pentester](https://github.com/visiongaiatechnology/redhardpentester)** и бенчмарка **[VGT RedHard](https://github.com/visiongaiatechnology/redhard)**. RedHard Pentester объединяет проверенные по исходникам подсистемы **[FailSafe ARTEX](https://github.com/failsafe-security/artex)** (`v0.3.32-failsafe.3`) и защищённый (`shell=False`) каталог инструментов по мотивам **[HexStrike AI](https://github.com/0x4m4/hexstrike-ai)** (`v6.0.0`). Это внутренние инструменты VGT, а не внешний аудит.
>
> **Ключевые находки `6.4.x` / `6.4.5` и аудита V7, исправленные в V7.0.0:**
> `GF-004` (защита от самобана / WP-Cron / self-heal), `GF-006` (усиление CI supply-chain), `GF-007` (HTML-стейт-машина Airlock), `GF-009` (PIE + Full RELRO + stripped + `checksec-gate.sh`), `BUG-01` (сброс трекинга при разбане Kinetic), `BUG-02` (корреляция HTTP `403` → Kinetic strikes), `BUG-04` (`flock(2)` на `core.sock` + проверка CLI-флагов), `BUG-05`/`OBS-01` (подсказка API и дедупликация батчей), **`FIND-001`–`006`** (регулярное выражение для логотипа, блокировка IPv6 zone ID и cloud-metadata/IMDS, строгий JSON в Preconfig, ограничение до 1 активного потока на устройство Guardian, проверка `pairSlot`/токена до декодирования `ML-DSA-87`; `VGT-AUDIT-20261225-GDV7`: `FAIL=0`, `0` открытых).

---

## 03 · Что нового в `V7.0.0`

- **Модульная архитектура Go (40 пакетов) и подмодули Rust:** строгий DAG (`L1 → 2a → 2b → 2c → L3 → L4`, 0 нарушений, 0 allowlist); крупнейшая SCC сокращена с **`192` → `94`** (`−51,0 %`).
- **Интерфейс Obsidian Champagne / Glass Amethyst (Dark-Only):** 3 тёмные темы + fallback `Classic 6.4.5`, золотой бейдж `V7`, аккордеон-меню со статичным футером, новая графическая обзорная панель `#home` + отдельная страница `Statistic`, галерея первого запуска, студия дизайна с локальным водяным знаком, 4 языка (`DE`/`EN`/`RU`/`zh-CN`), строгая CSP.
- **Мастер преднастройки (Preconfig Wizard):** 6 профилей (Desktop/Server), режимы `staged_observe` и `direct_enforce` с **Dead-Man's-Switch (2–5 мин, автооткат)**, экспорт `AGENTS.md`-промптов **без MCP**.
- **Постквантовая криптография:** гибридные подписи `ML-DSA-87` + `SLH-DSA-SHAKE-256s` для релизов/TUF/GeoIP, `KMAC256`, `VGT4` Core IPC; TLS 1.3 `X25519MLKEM768` на шлюзе `:9843` и строго PQC-only (`MLKEM1024`/`SecP384r1MLKEM1024`/`X25519MLKEM768`) на Guardian `:9846`.
- **GeDefense Guardian P2P + Android Alpha (`0.1.0-alpha.1`) и Desktop Tray `7.0.0`:** односторонний канал только для чтения, локальный QR-генератор и защищённое скачивание `.vgtg.json`, Qt6-трей (`GeDefense-7.0.0-Desktop-OneClick.run`).
- **Test-Mode `block_without_ban`, защита процессов панелей и Anti-Spyware `S20`/`S21`** (унаследованы и проверены на Go `1.27.5`).

---

## 04 · Ключевые возможности

| Уровень | Возможности | Ссылка |
|---|---|---|
| **Сеть (eBPF/XDP)** | Line-rate фильтрация до `sk_buff` (250k LPM), Kinetic, приоритет allowlist, `VERIFY_EMPTY` | [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) |
| **Нативный L7 WAF и модули A–E** | Zero-dep Go L7 WAF (`89,93 %` GoTestWAF TP / `0 %` FP), Web Exposure, WorkerGuard, `capture-helper`, LPE-блокер, Edge-прокси | [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) |
| **Host XDR и Anti-Spyware** | `AP-0`–`AP-9`, `CrossView`, `io_uring`, `StyX`, 5-сигнальный DNS, `S20`/`S21`, `pidfd` | [`docs/ANTISPYWARE.md`](docs/ANTISPYWARE.md) |
| **Ransomware и Vault** | Энтропия / rename-storm, `FAN_OPEN_EXEC_PERM`, `MALWARE_DENIED_INODES`, AES-256-GCM Vault | [`docs/SECURITY-MODEL.md`](docs/SECURITY-MODEL.md) |
| **Guardian P2P и Desktop Tray** | Отправитель только для чтения (`:9846`), Android Alpha, Qt6 Tray `7.0.0` | [§08](#08--gedefense-guardian-android-alpha) · [`desktop/tray/README.md`](desktop/tray/README.md) |

---

## 05 · Архитектура безопасности

Интерактивная диаграмма Mermaid *(поддерживает масштабирование на GitHub)*:

```mermaid
flowchart TB
  subgraph EXT["Domain 0 · Внешние клиенты"]
    OP["Браузер администратора (TLS 1.3 · X25519MLKEM768)"]
    APP["Guardian Android Alpha / PC (Только чтение · PQC Pin)"]
    NET["Внешний трафик Интернет / LAN"]
    TRAY["Desktop Tray 7.0.0 (Qt6 · Только чтение)"]
  end

  subgraph GW["Domain 1 · Публичный шлюз (UID gedefense-access)"]
    ACC["gedefense-access (:9843) · Argon2id · CSRF · Nonce CSP"]
  end

  subgraph CTRL["Domain 2 · Control Plane (UID gedefense · 0 Caps)"]
    API["gedefense-control (:9844) · internal/httpapi · 175 маршрутов"]
    L7["L7 WAF (AlertOnly) · XDR/SBC · Preconfig · FIM · TUF"]
    GRD["Guardian P2P (:9846 · Выкл. по умолч. · ML-KEM + ML-DSA-87)"]
    CAP["capture-helper (без доступа к секретам)"]
    CELL["cell-helper (изоляция парсеров)"]
  end

  subgraph CORE["Domain 3 · Привилегированное ядро (UID 0 · Static-PIE musl)"]
    RUST["gedefense-core · flock IPC VGT4 · pidfd Broker · AES-256-GCM Vault"]
  end

  subgraph KERN["Domain 4 · Ядро Linux (Rust no_std eBPF)"]
    XDP["eBPF / XDP Ingress (250k LPM · Allowlist · Lockdown)"]
    LSM["BPF-LSM · Titan Exec Gate · CredentialGuard · StyX Egress"]
  end

  OP -->|"HTTPS TLS 1.3"| ACC
  ACC -->|"HMAC Loopback"| API
  TRAY -.->|"Локальный сокет"| API
  GRD -->|"Односторонний поток (vgt-guardian-msg-v1)"| APP
  API --- L7
  API --- GRD
  CAP -->|"Только чтение"| API
  CELL -->|"Ограниченный результат"| API
  API <-->|"VGT4 IPC"| RUST
  RUST <-->|"Pinned Maps"| XDP
  RUST <-->|"Pinned LSM (0x47f)"| LSM
  NET --> XDP
  XDP -->|"Отфильтрованный трафик"| L7
```

> 📘 **Подробнее:** [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) · [`ARCHITECTURE.md`](ARCHITECTURE.md)

---

## 06 · Результаты бенчмарков (`VGT HardRed 1.3` и `GoTestWAF`)

> [!NOTE]
> **Прозрачность выборки (`n=1` против `n=3`):** Замер **`V7.0.0`** (`95.09 / 100 · PASS`, `n=1`, `2026-12-25`, коммит `19a2388`, `--skip-restore`, статическая метка пресета `6.4.1-max`) является **одиночным прогоном**; пропускная способность HTTP (`284.4 RPS` при `load_1m = 3.83`) не должна трактоваться как статистически окончательная против `n=3`. Конкуренты и `6.4.3` приведены по `3` прогонам (`μ ± σ`, неизменённые базовые линии `2026-12-06` — `n=1`). Детекторы L7 калибровались по корпусу GoTestWAF (без отдельного hold-out корпуса). **Wazuh** и **CrowdSec** не являются inline L7 WAF.

| Ранг | Система | Версия / Стек | n | Scope | In-Scope Eff. | Итог | A1 | A2 | A3 | A4 | HTTP RPS | p95 (мс) | RSS (MiB) | Gate |
|---:|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| **★** | **GeDefense Linux** *(новый)* | **`7.0.0`** (`19a2388`) | **1** | 100.0% | **93.75** | **95.09** *(n=1)* | 93.75 | 100.00 | 89.49 | 100.00 | 284.4 | 42.53 | **71.0** | **`PASS`** |
| **1** | **GeDefense Linux** *(`6.4.3`)* | `6.4.3` (`1215b30`) | 3 | 100.0% | 92.46 | **92.00 ± 1.40** | 92.46 | 100.00 | 87.44 | 86.04 | 454.9 | 30.25 | **70.9** | **`PASS`** |
| 2 | **SafeLine CE** *(2026-12-06)* | `9.4.7` | 1 | 45.5% | 56.79 | **50.41** *(n=1)* | 35.78 | 100.00 | 27.69 | 58.50 | 381.9 | 37.94 | 967.1 | `PASS` |
| 3 | **Wazuh** | `v4.14.11` + `auditd 3.1.2` | 3 | 81.8% | 22.83 | **49.33 ± 0.30** | 22.83 | 100.00 | 20.29 | 100.00 | 269.0 | 67.72 | 57.7 | `PASS` |
| 4 | **OSS + SafeLine** | `SafeLine 9.4.7` + `Suricata` + `Tetragon` + `ClamAV` + `Fail2Ban` | 3 | 90.9% | 37.58 | **49.21 ± 0.03** | 37.58 | 57.14 | 29.35 | 100.00 | 262.5 | 54.23 | 2518.3 | `PASS` |
| 5 | **OSS-Stack** | `ModSec 3.0.12 (CRS 3.3.5)` + OSS | 3 | 90.9% | 31.64 | **47.28 ± 0.04** | 31.64 | 57.14 | 33.10 | 100.00 | 270.8 | 48.98 | 1487.8 | `FAIL` |
| 6 | **Baseline** *(2026-12-06)* | `Ubuntu 24.04` + `Nginx 1.24.0` | 1 | 100.0% | 17.20 | **46.01** *(n=1)* | 17.20 | 100.00 | 16.37 | 100.00 | 462.2 | 24.30 | 35.4 | `CONDITIONAL` |
| 7 | **CrowdSec** | `v1.8.3` + Bouncers | 3 | 36.4% | 22.06 | **41.32 ± 0.00** | 14.05 | 100.00 | 0.00 | 100.00 | 598.1 | 22.18 | 240.8 | `PASS` |

**GoTestWAF (`403`-only, `0 × 429`):** **GeDefense `7.0.0` (`n=1`):** **`607 / 675` (`89.93%` TP), `0 / 141` (`0.00%` FP)** · `6.4.3` (`n=3`): `607/675` (`89.93%`), `0/141` (`0.00%`) · `OSS+SafeLine`: `359/675` (`53.19%`), `0/141` · `OSS-Stack`: `231/675` (`34.22%`), `33/141` (`23.40%` FP).

📁 **Отчёты:** [`benchmarks/vgt-hardred-7.0.0/`](benchmarks/vgt-hardred-7.0.0/) · [`benchmarks/vgt-hardred-6.4.3/`](benchmarks/vgt-hardred-6.4.3/)

---

## 07 · Верификация, тесты и целостность релиза

- **`SHA256SUMS` / `.sha256`:** проверяют **целостность**.
- **Гибридные подписи `ML-DSA-87` + `SLH-DSA-SHAKE-256s`** (закреплены через `pqc-root-keys.json` внутри `OneClick.run`): подтверждают **подлинность / источник**.
- **`build-provenance.json` + `sbom.spdx.json`:** связывают воспроизводимую сборку (`go1.27.5`, `rust 1.97.1`) и зависимости.
- **Фокусный аудит `VGT-100` (`VGT-AUDIT-20261225-GDV7`):** `34/91` применимых `PASS`, `9` `NOT_APPLICABLE`, **`FAIL=0`**, `0` открытых замечаний; `57` пунктов вне фокуса честно оставлены **`NOT_TESTED`**.

---

## 08 · GeDefense Guardian (Android Alpha)

[**`VGT_GeDefense_Guardian_0.1.0-alpha.1.apk`**](https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/VGT_GeDefense_Guardian_0.1.0-alpha.1.apk) · [**`.sha256`**](https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/VGT_GeDefense_Guardian_0.1.0-alpha.1.apk.sha256)

Отдельное Android-приложение (Kotlin/Android Views без AndroidX/Play Services + Go `1.27.5` `libvgt_guardian_client.so` + `AndroidKeyStore` AES-256-GCM + офлайн-ZXing). **Строго односторонне (`Сервер/ПК → Телефон/ПК`)** и только для чтения.

**Как работает сопряжение:**
1. Включите **`Guardian-App`** в панели GeDefense V7 (по умолчанию выключено) и укажите адрес (`your-host.example.com:9846` или VPN/LAN IP).
2. Откройте TCP-порт **`9846`** (`sudo ufw allow 9846/tcp`) либо используйте VPN/LAN.
3. Нажмите **Start new pairing** (одноразовый токен на **120 с**, локальный QR-код или защищённый `POST`-файл `.vgtg.json`).
4. Отсканируйте QR в приложении (**`+ Koppeln`**) — телефон создаёт собственный ключ `ML-DSA-87`.
5. Получайте тихие уведомления о статусе по закреплённому каналу PQC TLS 1.3; отзыв в 1 клик.

> [!CAUTION]
> **Предупреждение безопасности (Alpha `0.1.0-alpha.1`):** ранняя тестовая сборка (debug-подпись, без внешнего аудита). Не публикуйте QR-коды и файлы `.vgtg.json` — это временные секреты (`120 с`, одноразовое использование, макс. 3 попытки). Приложение работает строго в режиме чтения и не может выполнять команды на сервере.

---

## 09 · Установка

```bash
# 1) Полный стек GeDefense Linux V7.0.0
wget https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/VGT_GeDefense_V6_7.0.0_OneClick.run
wget https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/VGT_GeDefense_V6_7.0.0_OneClick.run.sha256
sha256sum --check VGT_GeDefense_V6_7.0.0_OneClick.run.sha256
chmod 0700 VGT_GeDefense_V6_7.0.0_OneClick.run
sudo ./VGT_GeDefense_V6_7.0.0_OneClick.run

# 2) Опционально: Qt6 Desktop Tray 7.0.0
wget https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/GeDefense-7.0.0-Desktop-OneClick.run
wget https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/GeDefense-7.0.0-Desktop-OneClick.run.sha256
sha256sum --check GeDefense-7.0.0-Desktop-OneClick.run.sha256
chmod 0755 GeDefense-7.0.0-Desktop-OneClick.run
./GeDefense-7.0.0-Desktop-OneClick.run
```

> 📘 **Руководство:** [`docs/INSTALLATION.md`](docs/INSTALLATION.md)

---

## 10 · Настройка и эксплуатация

Стартует в **`observe`** с мастером преднастройки (6 профилей, `staged_observe` или `direct_enforce` с Dead-Man's-Switch `2–5 мин`, промпты `AGENTS.md` без MCP). Подробнее: [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md).

---

## 11 · Модель безопасности и ограничения

Ключи подписи релизов хранятся офлайн (`docs/security/RELEASE-KEYS.md`). BPF-LSM требует `bpf` в `/sys/kernel/security/lsm`. Нет кластер-меша, MITM-расшифровки TLS и защиты от перенасыщения канала провайдера. `Witness`, `Parser Cells`, `Emergency Lockdown`, `Chameleon` и `Guardian` выключены по умолчанию. Мост WordPress остаётся alpha-версией ([`SECURITY.md`](SECURITY.md)).

---

## 12 · Документация и экосистема

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) · [`docs/ANTISPYWARE.md`](docs/ANTISPYWARE.md) · [`docs/architecture/GUARDIAN-SPEC.md`](docs/architecture/GUARDIAN-SPEC.md) · [`desktop/tray/README.md`](desktop/tray/README.md) · [`docs/security/CRYPTOGRAPHY.md`](docs/security/CRYPTOGRAPHY.md) · [`redhardpentester`](https://github.com/visiongaiatechnology/redhardpentester) · [`redhard`](https://github.com/visiongaiatechnology/redhard)
- Платформы: [`gedefense`](https://github.com/visiongaiatechnology/gedefense) · [`gedefensewin`](https://github.com/visiongaiatechnology/gedefensewin) · [`gedefenseandroid`](https://github.com/visiongaiatechnology/gedefenseandroid) · [`gedefense_androidtv`](https://github.com/visiongaiatechnology/gedefense_androidtv) · [`gedefensewp`](https://github.com/visiongaiatechnology/gedefensewp)

---

## 13 · История релизов

| Релиз | Дата | Основные изменения |
|---|---|---|
| **`v7.0.0`** *(текущий)* | `2026-12-25` | *Community Edition · CE*: 40-пакетный DAG (SCC `192→94`), Glass Amethyst UI, Preconfig, PQC, **Guardian P2P + Android Alpha**, **Desktop Tray `7.0.0`**, HardRed `95.09` (`n=1`), `GF-004/006/007/009`, `BUG-01..05`, `FIND-001..006` |
| `v6.4.5` | `2026-12-20` | Kinetic unban reset, L7→Kinetic strikes, Core IPC `flock`, A/B updater fix, Go `1.27.5`, `S20`/`S21` |
| `v6.4.3` | `2026-12-15` | Калибровка L7 WAF (`89.93%` / `0%` FP), изоляция `gedefense-capture`, гибридный PQC |

---

## 14 · Лицензирование и редакции

- **CE — Community Edition:** **`AGPL-3.0-only`** ([`LICENSE`](LICENSE)), бесплатно (`0 €`), коммерческое использование разрешено при соблюдении обязательств AGPL-3.0.
- **Business Edition / Mil Edition:** коммерческая лицензия без copyleft / для госсектора — по запросу через [github.com/visiongaiatechnology](https://github.com/visiongaiatechnology). Для внешних вкладов требуется CLA (предоставляется по запросу до слияния).

---

## 15 · Сторонние лицензии

Подробно: [`docs/compliance/THIRD-PARTY-LICENSES.md`](docs/compliance/THIRD-PARTY-LICENSES.md) (`jsVectorMap` MIT, `iplocate` CC BY-SA 4.0, `DB-IP Lite` CC BY 4.0, `sapics` PDDL, `Qt 6` LGPL-3.0, `ZXing` Apache-2.0 в отдельном APK Guardian).
