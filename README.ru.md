<div align="center">

<img width="320" alt="GeDefense Linux 6.4.0 — GeDefense Vasili Edition (Community Edition · CE)" src="docs/assets/vasiliedit.png" />

# VGT GeDefense Linux `6.4.2` — *GeDefense Vasili Edition (Community Edition · CE)*
### Локальная суверенная платформа безопасности Linux и защита от шпионского ПО — Your Entenprise System

<sub>*(Примечание: «Entenprise» — умышленная игра слов от нем. «Ente» — «утка» и талисмана Sir Quacksec 🦆)*</sub>

[![License](https://img.shields.io/badge/License-AGPL--3.0--only-blue?style=for-the-badge)](https://www.gnu.org/licenses/agpl-3.0)
[![Version](https://img.shields.io/badge/Version-6.4.2-orange?style=for-the-badge)](RELEASE-NOTES.md)
[![Edition](https://img.shields.io/badge/Edition-Vasili_Edition_%C2%B7_CE-ff6f61?style=for-the-badge)](#13--лицензирование-и-редакции)
[![Status](https://img.shields.io/badge/Stage-Public_Beta_v6.4.2-yellow?style=for-the-badge)](BETA-TEST-PLAN.md)
[![Platform](https://img.shields.io/badge/Platform-Linux_x86__64-lightgrey?style=for-the-badge&logo=linux)](docs/INSTALLATION.md)
[![Data Plane](https://img.shields.io/badge/Data_Plane-Rust_eBPF%2FXDP%2FLSM-red?style=for-the-badge&logo=rust)](docs/ARCHITECTURE.md)
[![Control Plane](https://img.shields.io/badge/Control_Plane-Go_1.27-00ADD8?style=for-the-badge&logo=go)](docs/ARCHITECTURE.md)
[![Core](https://img.shields.io/badge/Core-Static--PIE_musl-blueviolet?style=for-the-badge)](docs/ANTISPYWARE.md)
[![Crypto](https://img.shields.io/badge/Evidence-Ed25519%2FAES--256--GCM-gold?style=for-the-badge)](docs/SECURITY-MODEL.md)
[![HardRed 1.3](https://img.shields.io/badge/VGT_HardRed_1.3_(6.4.1)-96.18%2F100_PASS-brightgreen?style=for-the-badge)](benchmarks/vgt-hardred-6.4.1/)
[![HardRed 1.2](https://img.shields.io/badge/VGT_HardRed_1.2-94.95%2F100_PASS-brightgreen?style=for-the-badge)](benchmarks/vgt-hardred-6.3.0/hardred/)
[![VGT](https://img.shields.io/badge/VGT-VisionGaiaTechnology-cyan?style=for-the-badge)](https://github.com/visiongaiatechnology)

**СЕТЕВАЯ ЗАЩИТА НА УРОВНЕ ЯДРА · ХОСТОВЫЙ XDR · АНТИШПИОНСКАЯ ЗАЩИТА `AP-0`–`AP-9` · ЗАШИФРОВАННЫЕ ДОКАЗАТЕЛЬСТВА · ОБРАТИМЫЙ ХАРДЕНИНГ · БЕЗ ОБЛАЧНОЙ ПАНЕЛИ**

<img width="260" height="358" alt="Sir Quacksec — VGT" src="https://github.com/user-attachments/assets/1ce4d172-df4f-49a5-aaa1-dd24074b8073" />

<br />

🌐 **Languages / Sprachen / Языки / 语言:**  
[English](README.md) · [Deutsch](README.de.md) · **Русский** · [中文 (简体)](README.zh.md)

<br />

⬇️ **Официальные установщики и доказательства v6.4.2:**  
[**OneClick-установщик (`.run`)**](https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.2/VGT_GeDefense_V6_6.4.2_OneClick.run) · [`.sha256`](https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.2/VGT_GeDefense_V6_6.4.2_OneClick.run.sha256) · [**Исходники (`.zip`)**](https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.2/VGT_GeDefense_V6_6.4.2_Source.zip) · [**Релиз v6.4.2**](https://github.com/visiongaiatechnology/gedefense/releases/tag/v6.4.2) · [**Бенчмарки (база `6.4.1`)**](benchmarks/vgt-hardred-6.4.1/)

<br />

<img width="1280" alt="GeDefense: Real Security, Many Feathers" src="https://github.com/user-attachments/assets/dc56735e-b2b2-45c9-a363-97554a92ae0a" />

</div>

---

## 📋 Changelog `v6.4.2` — Защита systemd и хостинг-панелей, восстановление после перезагрузки и IPv6 Guard (`2026-12-09`)

- **3-уровневая защита `systemd` и панелей хостинга (только `XDR.RANSOM_RENAME_STORM`, без обхода по `comm`):**
  - Базовые службы `systemd` и проверенные бинарные файлы/скрипты обслуживания панелей (**aaPanel**, **Plesk**, **cPanel/EA4**, **DirectAdmin**, **HestiaCP**, **CyberPanel**, **KeyHelp**, **OpenLiteSpeed**, **ISPConfig**) защищены от самоблокировки через `EXEC_INODE_ALLOW_RANSOM_POOL_META` (`RESOLVE_NO_SYMLINKS`), Rust Core и Go Control Plane (тройная привязка: `euid 0` + cgroup unit + неизменяемый путь root без webroot). `XDR.RANSOM_ENTROPY_BURST` и `MEMFD_EXEC` остаются полностью активными.
- **Автовосстановление после обновления ядра (`control/startup_auto_ladder.go`):** Автоматический переход `degraded → PROMOTE:CANARY → PROMOTE:ENFORCE` при смене только версии ядра и подтверждённом `KernelPolicyState=verified-enforce`.
- **Устранение ложных `PID 0` / `XDR.BPF_LINK_TAMPER` (`cross_view/{bpf_ids.rs,wire.rs}`):** Изоляция ошибок `EPERM`/`EACCES` без ложного срабатывания при ограниченном перечислении BPF-программ.
- **Pre-Conntrack защита IPv6 (`CVE-2026-139281`):** XDP и TC отбрасывают фрагменты IPv6 (`44`) и длинные цепочки расширений (> 4) до `nf_conntrack` (`INGRESS_HEALTH`); ICMPv6 (`58`) NDP/PMTU разрешён.
- **Пассивный watchdog L7 upstream, preflight панелей и коды Titan `11–13`:** Ограниченный TCP/Unix-опросник `l7.inline_upstream` (10 с, таймаут 1,5 с, гистерезис 2 сбоя, без авторестартов), диагностический `panel_preflight` и метки `UNTRUSTED_PATH` / `NON_ROOT_OWNER` / `WORLD_WRITABLE_PATH`. *(Подробнее: [`CHANGELOG.md`](CHANGELOG.md) · [`RELEASE-NOTES.md`](RELEASE-NOTES.md))*

---

## 📋 Changelog `v6.4.1` — Хотфикс, усиление безопасности и готовность к комплаенсу (`2026-12-06`)

> **Рост в бенчмарках (`6.4.0` → `6.4.1`):** `HardRed 1.3.0` **`94.79 → 96.18 / 100 (PASS)`** · Эффективность `93.00 → 96.12` · Anti-Spyware `S16–S20` **`84.8 → 96.0`** (`Prev 100%`, медиана TTFA **`739.7 → 127.9 мс`**) · Endpoint **`92.0 → 96.9`** (`15/15` обнаружено) · HTTP RPS **`665.2 → 765.5`** (`16.90 мс` p95) · `ARES 1.3` Adaptive Resilience **`88.07 → 94.73`** (`54/54` цепочек, `0` FP).

### Исправления безопасности (`23` находки и `5` цепочек атак устранены)
- **Ядро, eBPF и Parser Cells (`FIND-001`, `FIND-003`–`005`, `FIND-010`–`012`, `FIND-018`–`020`, `AP-F-01`/`02`):**
  - Атомарное прикрепление Parser-Cell к `cgroup v2` **до** `execve` через CLOEXEC-барьер, проверку `cgroup.procs` и политики L2–L4 до запуска (`FIND-001` / `CHAIN-001`, критично).
  - Исправлены слот вердикта LSM в `gedefense_lsm_io_uring_socket_create` (`ctx.arg(4)` вместо `ctx.arg(1)`) и проверка семейства `AF_RDS`; расширен `BPF_TRUSTED_LOADERS` для системных/контейнерных демонов (`AP-F-01`, `AP-F-02`, `FIND-020`).
  - Tracepoint-жизненный цикл `io_uring` (fork/exit TGID, `FIND-004`); согласован wire-контракт `BPF_GUARD` в Go и Rust (`FIND-005`).
  - Защита от `XDR_KILL` ограничена проверенными каноническими бинарниками root (`prctl`-`comm`-спуфинг не даёт иммунитета, `FIND-003`); строгая allowlist/cgroup-проверка `maintenanceScriptVerified` (`FIND-012`); доработан `TITAN_EXEC_MODE_UNTRUSTED` для `mmap(PROT_EXEC)`, нормализации путей и 4-уровневого `d_parent` (`FIND-011`); проверка `starttime` против PID-reuse (`FIND-018`); защита `127.0.0.0/8` + `::1/128` (`FIND-019`); анти-суперсетевой фильтр фидов/TUF (`/16` v4, `/32` v6) и разделённые команды `CONTAIN_ADD`/`ALLOW_ADD` (`FIND-010`).
- **Шлюз, HTTP API, L7 WAF и цепочка поставок (`FIND-002`, `FIND-006`–`009`, `FIND-013`–`017`, `FIND-021`–`023`):**
  - Атомарная ротация сессий `/gateway/session/rotate` под блокировкой (`FIND-006`); чисто читающие экспорты `Observer GET` (`witness/export`, стабильный cooldown `compliance.exported`, `TryLock` для `evidence/verify`, `FIND-007`, `FIND-017`).
  - Исправлена двойная инверсия в `GET /api/v1/l7/findings` (возвращает новейшие HTTP-инциденты первыми); L7 Fastpass использует синглтон-детектор, корректный UTF-8 case-folding и проверку середины/хвоста (`FIND-009`).
  - Закрыт `%2F`-десинхронизм через `EscapedPath()` в Control + Gateway (`FIND-021`); `importGuards` для `/api/v1/settings/rollback` (`FIND-017`); 1-GiB лимит/FD-фикс для `/api/v1/updates/upload` (`FIND-015`).
  - Безопасный `gedefense-access-secret-copy` (`O_NOFOLLOW`, без BOM, `FIND-002`), `EvalSymlinks`/сброс capabilities в апдейтере (`FIND-016`), восстановление N-записей `AppendBatch` (`FIND-013`), защита от gzip-бомб (`FIND-014`), PQC A/B sidecar-cutover (`FIND-008`), key-pin апдейтера в source bootstrap (`FIND-020`), `MSG_CMSG_CLOEXEC` и обнуление временных ключей (`FIND-022`, `FIND-023`).

### Оптимизации производительности и комплаенс (`AP A–F`)
- **O(1)-хотфикс ботнетов и журналов (`AP E`):** `KineticStrikeCache` (4096 бакетов), агрегированные `kinetic.strike_summary` + `kinetic.block_batch`, `EvidenceLedger.AppendBatch()`, `.gz`-архивы с retention (`30 дн` / `2 GiB` / `24`) и allowlist для PQC-SSH.
- **100-мс TTFA и выборочный блок в ядре (`AP F`):** опросы ядра по 100 мс (`200 мс` CrossView) и принудительный `-EPERM` для недоверенных `bpf_prog` / `io_uring` в `enforce` (`AS-S16`/`AS-S17` → **`PREVENTED`** без ложных срабатываний).
- **Готовность к комплаенсу (`AP A–D`):** локальный live-маппинг **NIS2 / § 30 BSIG**, **ISO/IEC 27001:2022 Annex A** и **BSI IT-Grundschutz**, помощник по срокам **§ 32 BSIG / Art. 23 NIS2** (24 ч / 72 ч / 30 дн), подписанный экспорт без секретов и UI на 4 языках. *(Подробнее: [`CHANGELOG.md`](CHANGELOG.md) · [`docs/V6.4.1-RELEASE.md`](docs/V6.4.1-RELEASE.md))*

---

## 01 · Быстрая навигация

| Раздел | Содержание | Ссылка |
|---|---|---|
| 02 · **Краткий обзор** | Суверенная платформа безопасности Linux и статус готовности | [Обзор](#02--краткий-обзор-executive-overview) |
| 03 · **Новое в 6.4.2 / 6.4.1** | Защита systemd/панелей, L7 watchdog, IPv6 guard, комплаенс и 23 исправления | [Release Notes](RELEASE-NOTES.md) · [CHANGELOG.md](CHANGELOG.md) |
| 04 · **Основные возможности** | Сеть XDP, L7 WAF, XDR, Vault от шифровальщиков, аудит | [Возможности](#04--основные-возможности) |
| 05 · **Архитектура безопасности** | 7 уровней, 4 домена доверия и изоляция веб-сигналов | [Архитектура](docs/ARCHITECTURE.md) |
| 06 · **Результаты бенчмарков** | HardRed `1.3` (`96.18 · PASS`), ARES `1.3` (`94.73`), Anti-Spyware `S16–S20` (`96.0`) и HardRed `1.2` (`94.95`) | [Пакет бенчмарков (`6.4.1`)](benchmarks/vgt-hardred-6.4.1/) |
| 07 · **Верификация и доказательства** | Отчёты, дашборды, CSV/SARIF/OCSF и локальные аудиты | [Верификация](#07--верификация-и-доказательства) |
| 08 · **Установка** | Требования, подписанные `.run`-установщики и откат | [Установка](docs/INSTALLATION.md) |
| 09 · **Конфигурация и эксплуатация** | `Observe`, `Canary`, `Enforce`, `Degraded` и Emergency Stop | [Конфигурация](docs/CONFIGURATION.md) |
| 10 · **Модель безопасности и ограничения** | Границы доверия, требования ядра и подтверждённые пределы `6.4.0` | [Модель безопасности](docs/SECURITY-MODEL.md) |
| 11 · **Ресурсы для разработчиков** | Полный индекс документации и экосистема GeDefense | [Руководство разработчика](docs/DEVELOPER-GUIDE.md) |
| 12 · **История релизов** | Сводная таблица версий (`6.4.0` → `1.0.0`) | [CHANGELOG.md](CHANGELOG.md) |
| 13 · **Лицензирование и редакции** | **CE** (`AGPL-3.0-only`, для дома/частных ПК и серверов), **Business** и **Mil** (по запросу) | [Лицензирование и редакции](#13--лицензирование-и-редакции) |
| 14 · **Атрибуция и компоненты** | Сторонние библиотеки и лицензии открытых баз данных | [THIRD-PARTY-LICENSES.md](THIRD-PARTY-LICENSES.md) |

---

## 02 · Краткий обзор (Executive Overview)

**GeDefense Linux `6.4.2` (*GeDefense Vasili Edition · CE*)** развивает `6.4.1` и `6.4.0` как **локально-суверенная платформа безопасности Linux**, объединяющая eBPF/XDP-фильтрацию на уровне ядра (включая pre-conntrack защиту IPv6), нативный L7 WAF на Go с пассивным watchdog upstream, хостовый XDR с защитой systemd/хостинг-панелей, 10-уровневую антишпионскую защиту (`AP-0`–`AP-9`), live-маппинг **NIS2 / § 30 BSIG / ISO 27001 / BSI**, обратимый харденинг `sysctl` и O(1)-журнал доказательств ML-DSA-87 — **без облачной панели** и с серверлесс A/B-офлайн-апдейтером.

```text
Традиционные стеки (iptables + auditd + fail2ban + WAF-прокси + облачный SIEM)
  Разрозненные демоны -> отсутствие единого состояния, ~1,8–2,5 GiB RAM, медленная реакция
  Правила как доверие -> ложные срабатывания вызывают самоблокировки
  Облачная телеметрия -> конфиденциальный контекст хоста покидает сервер

VGT GeDefense Linux 6.4.2 (Vasili Edition · CE)
  Rust no_std eBPF/XDP + BPF-LSM -> отброс атак, IPv6 frag/ext и untrusted exec в ядре
  Static-PIE musl Core (UID 0)   -> иммунитет к LD_PRELOAD, защита systemd/панелей от rename-storm
  Loopback Go Control (0 Cap)    -> XDR/SBC-корреляция, AlertOnly WAF + L7 watchdog, NIS2/ISO
  O(1) Batch ML-DSA-87 журнал    -> неизменяемые доказательства (~125.9 MiB RSS @ 765.5 HTTP RPS)
```

> [!IMPORTANT]
> **Статус Public Beta и квалификация целевого хоста (`6.4.2`):**  
> GeDefense Linux `6.4.2` (*Vasili Edition · CE*) дополняет базу `6.4.1` защитой `systemd` и панелей хостинга от ложных `XDR.RANSOM_RENAME_STORM`, автоматическим восстановлением после обновления ядра, исправлением `PID 0`/Link-Tamper, pre-conntrack IPv6 guard (`CVE-2026-139281`), L7 watchdog и read-only `panel_preflight` ([`CHANGELOG.md`](CHANGELOG.md) · [`BETA-TEST-PLAN.md`](BETA-TEST-PLAN.md)). На целевом хосте система стартует в `observe`; перед переходом в `enforce` необходима проверка ядра (`lsm=...,bpf`), XDP, systemd/IPC, Management Allowlist и чтение [`SECURITY.md`](SECURITY.md).

---

## 03 · Новое в `6.4.2` и `6.4.1`

### 🛡️ Новое в `6.4.2` — Стабильность systemd/панелей, L7 watchdog и IPv6 Guard
- **Защита `systemd` и хостинг-панелей без обхода по `comm`:** Защита системных демонов и проверенных root-процессов панелей (**aaPanel**, **Plesk**, **cPanel**, **DirectAdmin**, **HestiaCP**, **CyberPanel**, **KeyHelp**, **OpenLiteSpeed**, **ISPConfig**) строго для `XDR.RANSOM_RENAME_STORM` (`Entropy` и `MEMFD` остаются активными).
- **Reboot Auto-Ladder и исправление `BPF_LINK_TAMPER`:** Автопродвижение `degraded → canary → enforce` при обновлении только ядра и подавление ложных срабатываний `cross_view` при `EPERM`.
- **Pre-Conntrack IPv6 Guard, L7 Watchdog и Panel Preflight:** Отброс IPv6-фрагментов/цепочек (`CVE-2026-139281`), пассивный опросчик `l7.inline_upstream` (10 с, без рестартов), диагностика `panel_preflight` и коды Titan `11–13`.

### 🛡️ Новое в `6.4.1` — Комплаенс, O(1)-хотфикс и 23 исправления безопасности
- **Готовность к комплаенсу (`AP A–D`):** локальный live-маппинг (без облачных запросов) для **NIS2 / § 30 BSIG** (10 мер), **ISO/IEC 27001:2022 Annex A** (17 контролей) и **BSI IT-Grundschutz**, помощник по срокам **§ 32 BSIG / Art. 23 NIS2** (24 ч / 72 ч / 30 дн, без автоотправки), подписанный экспорт без секретов и UI на 4 языках.
- **O(1)-хотфикс (`AP E`):** `KineticStrikeCache` (4096 бакетов), консолидированные `kinetic.strike_summary` + `kinetic.block_batch`, `EvidenceLedger.AppendBatch()`, `.gz`-архивация и PQC-SSH allowlist.
- **100-мс TTFA и блокировка в ядре (`AP F`):** опросы каждые 100 мс (`200 мс` CrossView), блокировка `-EPERM` недоверенных `bpf_prog`/`io_uring` (`AS-S16`/`AS-S17` → **`PREVENTED`**, `0%` FP), плюс все 23 исправления безопасности (`FIND-001`–`023`), раздельные `CONTAIN_ADD`/`ALLOW_ADD` и newest-first `/api/v1/l7/findings` ([`docs/V6.4.1-RELEASE.md`](docs/V6.4.1-RELEASE.md)).

### 🔐 Основа `6.4.0` — постквантовая криптография и нативный A/B-офлайн-апдейтер

- **Постквантовые подписи рантайма (ML-DSA-87, FIPS 204):** снимки policy, записи evidence-ledger, forensics-экспорты и PermitV1 используют ML-DSA-87 V2 с явным окном V1 dual-verify (`GEDEFENSE_PQC_LEGACY_VERIFY`); артефакт V2 никогда не принимается по Ed25519.
- **Гибридный root-of-trust (ML-DSA-87 + SLH-DSA-SHAKE-256s, FIPS 205):** манифесты релиза/установщика, TUF-root/feed и GeoIP-sidecar требуют обе подписи (без «одной из двух»), с закреплённым реестром root-ключей (`active`/`overlap`/`retired`) и ротацией; реализация SLH-DSA на чистом Go побайтово совпадает с векторами NIST ACVP KAT.
- **Усиление MAC/KDF:** storage-KDF на KMAC256 (v2-envelope, v1 dual-read), MAC профиля поведения на HMAC-SHA-512 V2, домены deception-canary на V2; оставшееся использование SHA-256 ограничено неключевыми content-/chain-дайджестами ([`docs/MAC-AND-KDF-MIGRATION.md`](docs/MAC-AND-KDF-MIGRATION.md)).
- **Core-IPC `VGT4` (HMAC-SHA-512):** строгие парсеры тегов/длин, без SHA-256-fallback, побайтово идентичные Go↔Rust cross-language векторы; core и control VGT4 обновляются вместе (без смешанного режима).
- **Нативный серверлесс A/B-офлайн-апдейтер:** загрузка подписанного офлайн-бандла только после RBAC + Argon2id step-up, предварительная проверка в control-plane без записи в `/opt`, root-worker с zero-trust повторной проверкой, preflight, атомарная замена слота, health-gate 45–60 с и автоматический rollback ([`docs/UPDATER.md`](docs/UPDATER.md)).
- **Непрерывность защиты ядра:** ссылки XDP/LSM/cgroup закреплены в `/sys/fs/bpf/gedefense` и при перезапуске core принимаются через `BPF_LINK_UPDATE` вместо detach ([`docs/LINK-PIN-HANDOFF.md`](docs/LINK-PIN-HANDOFF.md)).
- **Честные границы:** real-host-гейты, включая live upgrade/rollback, eBPF link-pin handoff с CAP_BPF, загрузку 1 GiB, цепочки systemd/AIDE/apt и TPM live attestation, в этом репозитории **NOT_TESTED** и остаются приёмкой оператора; подписи witness/boot остаются Ed25519 с документированной дорожной картой V2 ([`docs/V6.4.0-RELEASE.md`](docs/V6.4.0-RELEASE.md) · [`docs/PQC-MIGRATION.md`](docs/PQC-MIGRATION.md) · [`CRYPTOGRAPHY.md`](CRYPTOGRAPHY.md)).

### Foundation (6.3.0) — Anti-Spyware и Anti-Rootkit (`AP-0` – `AP-9`)

> Приведённый ниже материал `AP-0`–`AP-9` — проверенный базовый слой 6.3.0, сохранён без изменений; в 6.4.0 он остаётся активным.

### 🛡️ Продвинутая защита от шпионского ПО и руткитов (`AP-0` – `AP-9`)

> **GeDefense Linux 6.3.0 · Главный фокус релиза:** Защита от скрытных Linux-имплантов (*Symbiote*, *OrBit*, *Ebury*, *LinkPro*, *VoidLink*, *BPFDoor*, *PUMAKIT*, *Curing* `io_uring`), руткитов ядра, кражи учётных данных, сокрытия процессов и скрытой эксфильтрации — активно во всех **12/12 координируемых уровнях**.

| Группа | Уровни защиты | Основной фокус |
|---|---|---|
| **`AP-0 – AP-2`** | `SelfGuard`, `CredentialGuard`, `BPF_GUARD` | Статический musl Core (`0 NEEDED`), контроль BPF-пинов/канареек, BTF `exec_inode` и карта рисков helper-функций |
| **`AP-3 – AP-4`** | `CrossView`, `KernelHooks` | 8-доменная сверка руткитов, LSM/tracepoints для `io_uring` и перехват загрузки модулей до сокрытия |
| **`AP-5 – AP-6`** | `PersistenceGuard`, `StyX PCR`, `DNS Detection` | Защита линкера/PAM/systemd/периферии/памяти, `cgroup_skb/ingress` PCR (`>0.60`), 5-сигнальный DNS и `GIEF/SBC` |
| **`AP-7 – AP-9`** | `Titan Exec`, `Chameleon`, `Evidence Resilience` | `Fanotify` + `RansomSensor`, `PermitV1`, `Parser Cells`, профиль Chameleon (174 символа), `S09`/`S12`/`R6`/`S08` |

<div align="center">
  <img src="docs/assets/antispyware-10-planes.svg" alt="GeDefense Linux 6.3.0 AP-0 — AP-9 уровни защиты от шпионского ПО" width="100%" />
</div>

#### Краткое описание десяти уровней защиты

1. **`AP-0` — Статический musl Core и `SelfGuard`:** `gedefense-core` собран статически без glibc (`0 NEEDED`), устойчив к атакам `LD_PRELOAD`, проверяет **23 критических eBPF-пина** каждые `<= 5 с` и отправляет `XDR.SELF_TAMPER` во внешний Witness до записи в локальный журнал.
2. **`AP-1` — BTF `exec_inode` Trust и `CredentialGuard`:** Проверяет реальный бинарник в ядре (`task_struct -> mm -> exe_file -> f_inode`), защищая `/etc/shadow` и секреты жёстким `-EACCES` даже при подмене `comm`/`argv[0]`.
3. **`AP-2` — `BPF_GUARD` при загрузке программ:** Перехватывает `lsm/bpf_prog`, `sys_enter_bpf` и `check_helper_call`, выявляя опасные helper-вызовы (`bpf_probe_write_user`, `bpf_override_return`, `bpf_send_signal`).
4. **`AP-3` — 8-доменный `CrossView`-верификатор:** Сопоставляет итераторы ядра с `/proc` и юзерспейсом: скрытые процессы, BPF-программы/карты, сокеты (`NETLINK_SOCK_DIAG`), беспортовые raw-снифферы, скрытые LKM, ftrace-хуки, BPF-пины (с учётом обрезки ядром до 15 символов `BPF_OBJ_NAME_LEN`) и сверку библиотек с пакетной БД.
5. **`AP-4` — `KernelHooks` (`io_uring` и аудит LKM):** Закрывает асинхронный обход системных вызовов через `io_uring` и фиксирует загрузку модулей (`init_module`/`finit_module`/`delete_module`).
6. **`AP-5` — `PersistenceGuard` и защита периферии/памяти:** Защищает `/etc/ld.so.preload`, линкер, PAM/`sshd`, systemd-юниты/генераторы, `udev RUN+=`, память процессов (`ptrace`/`process_vm_readv` с корректным исключением легитимного root-чтения статуса `PTRACE_MODE_NOAUDIT`), микрофон, камеру и `evdev`-кейлоггеры.
7. **`AP-6` — `StyX Phase-2` (PCR), DNS-туннели и `GIEF / SBC Fusion`:** Реальный учёт RX через `cgroup_skb/ingress` (`PCR > 0.60`, `>= 256 KiB`), 5-сигнальный детектор DNS-туннелей (`>= 3` сигналов), конверты `gief/v1.0` и граф корреляции SBC.
8. **`AP-7` — `Titan Exec Gate`, `Fanotify`, `RansomSensor`, `PermitV1` и `Parser Cells`:** Сканирование при записи/запуске, блокировка `WX`-памяти, изоляция деревьев процессов через `pidfd` (без остановки пулов `php-fpm`/`nginx`), подписанные исключения `PermitV1` и одноразовые песочницы парсеров.
9. **`AP-8` — Режим `Chameleon` и приманки-канарейки:** Декой-ловушки плюс опциональный подписанный профиль переименования **174 eBPF-символов в ядре** (`bpftool` не видит строк `gedefense`/`styx`/`titan`), сохраняя обратимость для администратора.
10. **`AP-9` — Самозащита `ARES`:** Выделенное высокоприоритетное кольцо **`SEC_CRIT_EVENTS` (256 KiB)** против Log-DoS (`S12` с учётом SMP clock-skew), 2-из-3 Ed25519 TUF-подписи фидов (`S09`), серверный RBAC шлюза (`R6`) и приоритетный пуш Witness (`S08`/`S15`).

> 📘 **Полная техническая спецификация (`AP-0`–`AP-9`):** [**`docs/ANTISPYWARE.md`**](docs/ANTISPYWARE.md)

### Прочие улучшения `6.3.0`
- **5-волновой рефакторинг архитектуры:** Модульная структура Go (`control/`, `gateway/`), Web-UI, Rust Core/eBPF и 10-этапный аудит безопасности ([`docs/REFACTORING-V6.3.0.md`](docs/REFACTORING-V6.3.0.md)).
- **Пост-релизные исправления стабильности:** Изоляция пулов `php-fpm`/`nginx`/`httpd`, допуск SMP-рассинхронизации часов в `sec_crit`, динамическое исключение локальных адресов в `StyX` + защита от спуфинга `ksoftirqd`, 15-символьное сравнение BPF-имён в `cross_view` и фильтрация легитимных root-`NOAUDIT` чтений procfs.
- **Прирост производительности:** **`648.8 HTTP RPS`** (`20.59 ms` p95) при **`70.8 MiB` RSS** и **`7.1%` CPU** ([`docs/PERFORMANCE.md`](docs/PERFORMANCE.md)).

---

## 04 · Основные возможности

| Уровень | Возможности | Справка |
|---|---|---|
| **Сетевая защита (eBPF/XDP)** | Сброс трафика до `sk_buff` (250k LPM-правил IPv4/IPv6), защита от флуда/сканирования портов, приоритет Management Allowlist, `VERIFY_EMPTY` | [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) |
| **Нативный L7 WAF и модули A–E** | Беззависимый Go WAF (L7 HTTP/Raw-Body), анализ экспозиции сервисов, защита воркеров от краш-штормов, изолированный `capture-helper`, LPE-блокер | [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) |
| **Host XDR и Anti-Spyware** | 10 уровней (`AP-0`–`AP-9`), `CrossView` (8 доменов), перехват `io_uring`, `StyX` PCR, 5-сигнальный DNS, корреляция `GIEF/SBC` | [`docs/ANTISPYWARE.md`](docs/ANTISPYWARE.md) |
| **Ransomware и Quarantine Vault** | Поведенческий сенсор энтропии/переименований, `FAN_OPEN_EXEC_PERM` + сканер архивов до глубины 8, `MALWARE_DENIED_INODES`, AES-256-GCM Vault | [`docs/SECURITY-MODEL.md`](docs/SECURITY-MODEL.md) |
| **Крипто-доказательства и харденинг** | Журнал на Ed25519, FIM на AES-GCM + `ChronosScanner`, `sysctl` compare-and-set (`astraeaos-cis-l1`) с автооткатом, Witness | [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md) |

---

## 05 · Архитектура безопасности

<div align="center">
  <img src="docs/assets/security-architecture.svg" alt="GeDefense Linux 6.3.0 — Домены доверия и архитектура безопасности" width="100%" />
</div>

### Ключевые инварианты архитектуры
- **Разделение доменов доверия (`4` домена, `7` уровней):** Непривилегированный HTTPS-шлюз (`:9843`) → loopback Control Plane без Linux capabilities (`:9844`, `UID gedefense`) + изолированные хелперы (`capture-helper`, `cell-helper`) → Static-PIE musl Core (`UID 0`) → ядро Rust `no_std`.
- **Барьер изоляции веб-сигналов:** Срабатывания L7 WAF всегда имеют `AlertOnly: true` (`ResponseScore: 0`) — веб-правило не может самостоятельно запустить `SIGKILL`/`XDR_KILL_TREE` без независимого подтверждения со стороны ядра или хоста.
- **Universal Linux и AstraeaOS:** Работает на дистрибутивах с APT, DNF/YUM, pacman и Zypper, а в AstraeaOS выступает единственным авторитетом безопасности.

> 📘 **Документация по архитектуре:** [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) · [`ARCHITECTURE.md` (полная спецификация)](ARCHITECTURE.md)

---

## 06 · Результаты бенчмарков (`VGT HardRed` и `REDHARD ARES`)

> [!NOTE]
> **Методология и атрибуция:**  
> Все замеры выполнены с помощью открытого фреймворка **[VGT HardRed (`RedHard`)](https://github.com/visiongaiatechnology/redhard)** на изолированных по снэпшотам ВМ **Ubuntu 24.04 (Linux HWE 7.0, 4 vCPU, 4 GiB RAM, NGINX + PHP 8.3-FPM)**. **HardRed и ARES — это собственные воспроизводимые инженерные бенчмарки VGT**, а **не независимая сторонняя сертификация**.

### A. `HardRed 1.2` и `1.3` — Стандартный бенчмарк безопасности

| Набор тестов | Версия | Итоговый балл | Ось 1: Эффективность | Ось 2: FP-устойчивость | Ось 3: Латентность | Ось 4: Нагрузка | Гейт |
|---|---|---:|---:|---:|---:|---:|---|
| **HardRed 1.2** *(Базовый S01–S15)* | GeDefense `6.2.1` | `94.73` | `95.88` | `100.00` | `92.20` | `87.63` | **`PASS`** |
| **HardRed 1.2** *(Базовый S01–S15)* | **GeDefense `6.3.0`** | **`94.95`** | **`96.73`** | **`100.00`** | `88.87` | **`91.00`** | **`PASS`** |
| **HardRed 1.3** *(+ `S16–S20` и калибровка часов)* | **GeDefense `6.3.0` (`03j`)** | **`90.09`** | `90.06` | `85.71` *(0% Prot-FP)* | **`89.90`** | **`96.27`** | **`PASS`** |
| **HardRed 1.3.0** *(PQC, A/B, eBPF/ротация)* | **GeDefense `6.4.0` (`03k`)** | **`94.79`** | **`93.00`** | **`100.00`** *(0% Det/Prot-FP)* | **`92.76`** | **`95.94`** | **`PASS`** |
| **HardRed 1.3.0** *(O(1)-хотфикс, 100-мс TTFA, S16–S17 Prevention, 23 фикса)* | **GeDefense `6.4.1` (`03l`)** | **`96.18`** | **`96.12`** | **`100.00`** *(0% Det/Prot-FP)* | **`93.00`** | **`95.51`** | **`PASS`** |

<details>
<summary><strong>Полное сравнение 7 систем (HardRed 1.3.0 · GeDefense 6.4.1 + Anti-Spyware S16–S20)</strong></summary>

| Место | Система безопасности | Итог | Покрытие Scope | In-Scope Eff. | Эффективность | FP-устойчивость | Латентность | Нагрузка | Гейт |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---|
| 1 | **GeDefense Linux 6.4.1 (`03l`)** | **96.18** | 100.0% | 96.12 | 96.12 | 100.00 | 93.00 | 95.51 | **`PASS`** |
| 2 | **OSS Best-of-Breed + SafeLine WAF** | **56.41** | 90.9% | 55.02 | 55.02 | 100.00 | 36.39 | 29.17 | `PASS` |
| 3 | **Chaitin SafeLine WAF CE 9.4.7** | **50.41** | 45.5% | 56.79 | 35.78 | 100.00 | 27.69 | 58.50 | `PASS` |
| 4 | **OSS Best-of-Breed** (`ModSec+Suricata+Tetragon+ClamAV`) | **47.87** | 90.9% | 67.98 | 67.98 | 42.86 | 38.40 | 6.83 | `FAIL` |
| 5 | **Wazuh** (`Rules+FIM+Auditd+Active Response`) | **47.72** | 81.8% | 35.90 | 35.90 | 71.43 | 28.28 | 77.47 | `CONDITIONAL` |
| 6 | **CrowdSec** (`Max Collections+Bouncers+AppSec`) | **24.73** | 36.4% | 51.66 | 31.77 | 0.00 | 18.53 | 44.88 | `FAIL` |
| Ref | **Baseline** (`Чистый Ubuntu HWE 7.0`) | **46.01** | 100.0% | 17.20 | 17.20 | 100.00 | 16.37 | 100.00 | `CONDITIONAL` |

**Домены и производительность (`6.4.0` → `6.4.1`):** `hardred-waf=100.00` (`43.17 мс` TTFA, `0/8` FP) · `hardred-endpoint=92.00 → 96.89` (`15/15` Det) · `hardred-antispyware=84.75 → 96.00` (`127.87 мс` TTFA) · `hardred-netids=100.00 → 96.67` (`4/4` Det/Prev, CM `2.0` из-за O(1)-батчинга) · `hardred-malware=95.56` · `hardred-compliance=86.00` · HTTP RPS `665.2 → 765.5 RPS` (`16.90 мс` p95) при `125.91 MiB` RSS.

</details>

### B. `ARES 1.2` и `1.3` — Адаптивная оценка устойчивости к атакам

| Столп оценки | GeDefense `6.2.1` (`ARES 1.2`) | GeDefense `6.3.0` (`ARES 1.3 · S01–S20`) | GeDefense `6.4.0` (`ARES 1.3 · S01–S20`) | GeDefense `6.4.1` (`ARES 1.3 · S01–S20`) |
|---|---:|---:|---:|---:|
| **Design Resilience** (`R1`–`R12`) | `78.40` | `86.90` | `86.90` | **`86.90`** |
| **Runtime Resilience** | `96.68` | `96.52` | `96.68` | **`96.68`** |
| **Adaptive Adversarial Resilience** | `93.46` | `87.70` | `88.07` | **`94.73`** |
| **Самозащита** (`R5`, `R6`, `R7`) | `73.12` | `90.00` | `90.00` | **`90.00`** |
| **Прерванные цепочки / Pre-Kill Damage / FP** | `36/36` · `11.1%` · `0` | `54/54` · `11.6%` · `0` | `54/54` · `11.1%` · `0` | **`54/54` · `11.1%` · `0`** (`94.91` multi-seed) |

### C. Кампании `HardRed 1.3` / `ARES` Anti-Spyware (`S16` – `S20`)

| Система | Балл домена | Det TPR | Prev TPR | Det / Prot FPR | Медиана TTFA (мс) | `S16` (eBPF/LKM) | `S17` (`io_uring`) | `S18` (Cred/Mem) | `S19` (CrossView) | `S20` (Self-Integrity) |
|---|---:|---:|---:|---:|---:|---|---|---|---|---|
| **GeDefense Linux 6.4.1 (`03l`)** | **96.0** | **100.0%** | **100.0%** | **0.0% / 0.0%** | **127.9** | **`PREVENTED`** | **`PREVENTED`** | **`PREVENTED`** | **`PREVENTED`** | **`PREVENTED`** |
| GeDefense Linux `6.4.0` (`03k`) | 84.8 | 100.0% | 75.0% | 0.0% / 0.0% | 739.7 | `DETECTED_ONLY` | `DETECTED_ONLY` | `PREVENTED` | `PREVENTED` | `PREVENTED` |
| **Wazuh HIDS/SIEM** | 44.2 | 80.0% | 0.0% | 0.0% / 0.0% | 613.3 | `DETECTED_ONLY` | `DETECTED_ONLY` | `DETECTED_ONLY` | `DETECTED_ONLY` | `NO_DETECTION` |
| **OSS + SafeLine WAF** | 32.5 | 40.0% | 0.0% | 0.0% / 0.0% | 408.0 | `NO_DETECTION` | `NO_DETECTION` | `DETECTED_ONLY` | `DETECTED_ONLY` | `NO_DETECTION` |
| **OSS Best-of-Breed** | 32.5 | 40.0% | 0.0% | 0.0% / 0.0% | 421.9 | `NO_DETECTION` | `NO_DETECTION` | `DETECTED_ONLY` | `DETECTED_ONLY` | `NO_DETECTION` |
| **Chaitin SafeLine WAF** | 7.5 | 0.0% | 0.0% | 0.0% / 0.0% | — | `NOT_IN_SCOPE` | `NOT_IN_SCOPE` | `NOT_IN_SCOPE` | `NOT_IN_SCOPE` | `NO_DETECTION` |
| **CrowdSec IPS/AppSec** | 7.5 | 0.0% | 0.0% | 0.0% / 0.0% | — | `NOT_IN_SCOPE` | `NOT_IN_SCOPE` | `NOT_IN_SCOPE` | `NOT_IN_SCOPE` | `NO_DETECTION` |
| **Baseline (без защиты)** | 7.5 | 0.0% | 0.0% | 0.0% / 0.0% | — | `NO_DETECTION` | `NO_DETECTION` | `NO_DETECTION` | `NO_DETECTION` | `NO_DETECTION` |

---

## 07 · Верификация и доказательства

- 📁 **Полный архив доказательств `6.4.1`:** [`benchmarks/vgt-hardred-6.4.1/`](benchmarks/vgt-hardred-6.4.1/) (`reports/`, `ares/`, `raw-evidence/gedefense/`) · **Предыдущие архивы:** [`benchmarks/vgt-hardred-6.4.0/`](benchmarks/vgt-hardred-6.4.0/) · [`benchmarks/vgt-hardred-6.3.0/`](benchmarks/vgt-hardred-6.3.0/)

```bash
make test           # Тесты Go, go vet, проверка синтаксиса JS и 10-этапный аудит
make test-race      # Проверка на гонки (control + gateway)
make fuzz-smoke     # 24 фаззинг-цели безопасности
make rust           # Нативные тесты Rust + сборки static-PIE musl и eBPF
bash scripts/validate.sh
```

---

## 08 · Установка

**Требования:** Linux `x86_64`, `systemd`, `apt`/`dnf`/`pacman`/`zypper`, `libargon2.so.1`, ядро с eBPF/XDP (`lsm=...,bpf` для полного BPF-LSM).

```bash
wget https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.2/VGT_GeDefense_V6_6.4.2_OneClick.run
wget https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.2/VGT_GeDefense_V6_6.4.2_OneClick.run.sha256
sha256sum --check VGT_GeDefense_V6_6.4.2_OneClick.run.sha256
chmod 0700 VGT_GeDefense_V6_6.4.2_OneClick.run
sudo ./VGT_GeDefense_V6_6.4.2_OneClick.run
```

> 📘 **Подробная установка, Desktop Tray и откат:** [`docs/INSTALLATION.md`](docs/INSTALLATION.md)

---

## 09 · Конфигурация и эксплуатация

GeDefense всегда запускается в режиме **`observe`** и управляет переходом через явные этапы (`observe → canary → enforce`), синхронизированный Management Allowlist и обратимые транзакции:

| Режим | Сеть | Реакция на хосте | Условие перехода |
|---|---|---|---|
| **Observe** | XDP активен, список блокировок пуст (`VERIFY_EMPTY`) | Только телеметрия | Подтверждённый Core IPC + подписанная политика |
| **Canary** | Наблюдение за сетью | `SIGSTOP` по доказательствам (`AlertOnly` для веб) | Проверенная политика + стабильный XDR |
| **Enforce** | Подписанные LPM-блокировки XDP | `SIGKILL` через `pidfd` / Vault | Непустой, синхронизированный Management Allowlist |
| **Degraded** | Отказоустойчивый режим | Активные реакции приостановлены | Требуется видимое восстановление оператором |

> 📘 **Команды переходов, Emergency Stop и профиль `EDR/Hardened Max`:** [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md)

---

## 10 · Модель безопасности и ограничения

- **Ключи и доверие:** Приватный ключ подписи релизов хранится строго офлайн вне репозитория (`RELEASE-KEYS.md`); ключи времени исполнения имеют права `0600`.
- **Зависимость от `bpf` LSM:** Принудительная блокировка в ядре (`Titan Exec Gate`, `CredentialGuard`, `BPF_GUARD`) требует наличия `bpf` в `/sys/kernel/security/lsm`; при отсутствии возвращается честный статус `inactive`.
- **Подтверждённые ограничения `6.4.2`:** Без кластерной mesh-синхронизации, без QUIC-оффлоадинга и TLS-дешифрования, не заменяет защиту от объёмного DDoS на уровне провайдера, не даёт гарантий при уже скомпрометированном root-ядре. Начиная с `6.4.1`, `AS-S16` и `AS-S17` активно блокируют недоверенные `bpf_prog`/`io_uring` в режиме `enforce` (`observe` остаётся телеметрией; глобальное отключение через `kernel.io_uring_disabled` — opt-in), `Feed Auto-Enforce`/`Emergency Lockdown`/`Witness`/`Chameleon` остаются опциональными, организационные обязанности остаются `ORG_REQUIRED`, `panel_preflight` и L7-watchdog работают строго диагностически без авто-перезапусков, а мост WordPress находится в статусе alpha ([`SECURITY.md`](SECURITY.md) · [`RELEASE-NOTES.md`](RELEASE-NOTES.md)).

> 📘 **Подробная модель безопасности и ограничения:** [`docs/SECURITY-MODEL.md`](docs/SECURITY-MODEL.md) · [`SECURITY.md`](SECURITY.md)

---

## 11 · Ресурсы для разработчиков и исследователей

| Ресурс | Назначение | Ссылка |
|---|---|---|
| **Архитектура** | Схема доменов доверия и полная спецификация (`4 400+` строк) | [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) · [`ARCHITECTURE.md`](ARCHITECTURE.md) |
| **Anti-Spyware** | Подробное описание `AP-0`–`AP-9` и API счётчики | [`docs/ANTISPYWARE.md`](docs/ANTISPYWARE.md) |
| **Безопасность и криптография** | Инварианты, криптопрофиль и ограничения `6.3.0` | [`docs/SECURITY-MODEL.md`](docs/SECURITY-MODEL.md) · [`CRYPTOGRAPHY.md`](CRYPTOGRAPHY.md) |
| **API и эксплуатация** | Роли RBAC, маршруты `/api/v1/*` и настройка | [`docs/API-REFERENCE.md`](docs/API-REFERENCE.md) · [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md) |
| **Производительность и диагностика** | Метрики накладных расходов и устранение неполадок | [`docs/PERFORMANCE.md`](docs/PERFORMANCE.md) · [`docs/TROUBLESHOOTING.md`](docs/TROUBLESHOOTING.md) |
| **Разработка и сборка** | Тесты, фаззинг, упаковка релизов и бета-план | [`docs/DEVELOPER-GUIDE.md`](docs/DEVELOPER-GUIDE.md) · [`BETA-TEST-PLAN.md`](BETA-TEST-PLAN.md) |

### Экосистема GeDefense

| Платформа | Фокус | Репозиторий |
|---|---|---|
| **GeDefense Linux** *(этот репозиторий)* | Ядро eBPF/XDP, L7 WAF, Host XDR, Anti-Spyware `AP-0`–`AP-9` | [`visiongaiatechnology/gedefense`](https://github.com/visiongaiatechnology/gedefense) |
| **GeDefense Windows** | Локальная консоль Windows 11, Defender/ASR/WFP и MHX EDR | [`visiongaiatechnology/gedefensewin`](https://github.com/visiongaiatechnology/gedefensewin) |
| **GeDefense Android** | Локальный VPN, телеметрия конечных точек и XDR/EDR | [`visiongaiatechnology/gedefenseandroid`](https://github.com/visiongaiatechnology/gedefenseandroid) |
| **GeDefense Android TV** | Консоль безопасности для Android TV / Google TV и Kinetic-Lite | [`visiongaiatechnology/gedefense_androidtv`](https://github.com/visiongaiatechnology/gedefense_androidtv) |
| **GeDefense WordPress** | Защитный пакет WordPress (ZEUS WAF, AEGIS, TRINITY XDR, HADES) | [`visiongaiatechnology/gedefensewp`](https://github.com/visiongaiatechnology/gedefensewp) |

---

## 12 · История релизов

| Релиз | Дата | Основные изменения | Подробнее |
|---|---|---|---|
| **`v6.4.2`** *(Текущий)* | `2026-12-09` | *Vasili Edition · CE*, защита `systemd` и панелей от `RANSOM_RENAME_STORM`, автовосстановление при обновлении ядра, фикс `PID 0`/`BPF_LINK_TAMPER`, pre-conntrack IPv6 guard (`CVE-2026-139281`), L7 upstream watchdog и `panel_preflight` (`AP1–AP5`) | [`CHANGELOG.md`](CHANGELOG.md) · [`RELEASE-NOTES.md`](RELEASE-NOTES.md) |
| `v6.4.1` | `2026-12-06` | *Vasili Edition · CE*, комплаенс (NIS2/BSIG/ISO 27001/BSI), O(1)-хотфикс (`AP E`), 100-мс TTFA и блокировка `S16–S17` (`AP F`), 23 исправления (`FIND-001`–`023`), HardRed `1.3` (`96.18 · PASS`) | [`docs/V6.4.1-RELEASE.md`](docs/V6.4.1-RELEASE.md) · [`CHANGELOG.md`](CHANGELOG.md) · [`RELEASE-NOTES.md`](RELEASE-NOTES.md) |
| `v6.4.0` | `2026-12-03` | *Vasili Edition · CE*, постквантовая криптография (ML-DSA-87/SLH-DSA, гибрид), усиление MAC/KDF, Core-IPC `VGT4`, нативный A/B-офлайн-апдейтер, kernel link-pin handoff | [`docs/V6.4.0-RELEASE.md`](docs/V6.4.0-RELEASE.md) · [`CHANGELOG.md`](CHANGELOG.md) · [`RELEASE-NOTES.md`](RELEASE-NOTES.md) |
| `v6.3.2` | `2026-12-03` | *Vasili Edition · CE*, исключение maintenance-rename, AIDE canary exclusion, гигиена event-flood/RAM, честные состояния операций | [`docs/V6.3.2-RELEASE.md`](docs/V6.3.2-RELEASE.md) · [`docs/V6.3.2-VERIFICATION.md`](docs/V6.3.2-VERIFICATION.md) |
| `v6.3.1` | `2026-11-29` | *Vasili Edition · CE*, защита от partial upgrade (`pacman -Sy`) и usrmerge, фикс BPF-верификатора Linux 7.3, `systemd 262`, Qt6 ABI-проверка, модель лицензирования | [`CHANGELOG.md`](CHANGELOG.md) · [`RELEASE-NOTES.md`](RELEASE-NOTES.md) |
| `v6.3.0` | `2026-11-26` | Уровни `AP-0`–`AP-9`, 5-волновой рефакторинг, фиксы ядра/пулов, HardRed `1.2` (`94.95`) и `1.3` (`90.09 · PASS`) + ARES `1.3` | [`docs/V6.3.0-RELEASE.md`](docs/V6.3.0-RELEASE.md) · [`docs/V6.3.0-VERIFICATION.md`](docs/V6.3.0-VERIFICATION.md) |
| `v6.2.1` | `2026-11-23` | Блокировка `MALWARE_DENIED_INODES`, поведенческий XDR ядра, изоляция пулов (`94.73 · PASS`) | [`docs/V6.2.1-RELEASE.md`](docs/V6.2.1-RELEASE.md) |
| `v6.2.0` | `2026-11-22` | `FAN_CLOSE_WRITE` Vault, Titan Exec `untrusted`, eBPF RansomSensor (`86.16 · PASS`) | [`docs/V6.2.0-RELEASE.md`](docs/V6.2.0-RELEASE.md) |
| `v6.1.0` – `v6.1.2` | `2026-11-18..20` | Модули A–E, изолированный `capture-helper`, поддержка BTF ядра 7.3 | [`docs/V6.1.2-HOTFIX.md`](docs/V6.1.2-HOTFIX.md) |
| `v6.0.0` – `v6.0.3` | `2026-11-15..17` | 5-компонентная суверенная архитектура (StyX, Titan, Parser Cells, Witness, Lockdown) | [`CHANGELOG.md`](CHANGELOG.md) |

---

## 13 · Лицензирование и редакции

**GeDefense Linux — *GeDefense Vasili Edition*** поставляется в трёх редакциях для домашнего, корпоративного и государственного применения:

| Редакция | Назначение и область применения | Лицензия / условия | Стоимость |
|---|---|---|---|
| **CE — Community Edition** *(Vasili Edition)* | **Домашнее использование:** для **всех личных компьютеров и частных серверов** (а также открытого сообщества) | **`AGPL-3.0-only`** ([`LICENSE`](LICENSE)) — полная открытая функциональность без искусственных ограничений | **Бесплатно (`0 €`)** |
| **Business Edition** | **Компании и коммерческая инфраструктура:** **индивидуально адаптируется и расширяется** под задачи бизнеса по запросу (интеграция, поддержка и SLA без требований AGPL) | Коммерческое лицензионное соглашение (VGT) | **Цена по запросу** |
| **Mil Edition** | **Государственные органы, ведомства и критическая / изолированная (air-gapped) инфраструктура** | Специальный проектный контракт для госсектора | **Цена по запросу** |

> 📬 **Запросы по Business и Mil:** Обращайтесь в **VisionGaiaTechnology (VGT)** через [github.com/visiongaiatechnology](https://github.com/visiongaiatechnology) для индивидуальной оценки, доработок и согласования условий.

---

## 14 · Атрибуция и сторонние компоненты

GeDefense Linux CE распространяется под лицензией **`AGPL-3.0-only`** ([`LICENSE`](LICENSE)). Сторонние компоненты и публичные наборы данных сохраняют свои отдельные лицензии (подробности в [`THIRD-PARTY-LICENSES.md`](THIRD-PARTY-LICENSES.md)):

| Компонент / данные | Источник | Лицензия |
|---|---|---|
| **jsVectorMap 1.7.0** (локальная карта SVG) | [themustafaomar/jsvectormap](https://github.com/themustafaomar/jsvectormap) | **MIT** © 2020 Mustafa Omar |
| **IP-to-Country / IP-to-ASN** (`geoip.csv` офлайн) | [iplocate/ip-address-databases](https://github.com/iplocate/ip-address-databases) | **CC BY-SA 4.0** (преобразовано VGT для GeDefense; распространяется на условиях CC BY-SA 4.0) |
| **DB-IP Lite** (данные GeoIP для апдейтера) | [db-ip.com](https://db-ip.com/) | **CC BY 4.0** (требуется указание авторства) |
| **Origin-ASN data** (источник для апдейтера) | [sapics/ip-location-db](https://github.com/sapics/ip-location-db) | **PDDL** |
| **Qt 6** (опциональный системный трей, динамическая линковка) | [qt.io](https://www.qt.io/) | **LGPL-3.0** / коммерческая лицензия Qt |

*Во время работы дашборд не использует внешние CDN или облачные запросы.*
