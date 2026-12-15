<div align="center">

<img width="320" alt="GeDefense Linux 6.4.3 — GeDefense Vasili Edition (Community Edition · CE)" src="docs/assets/vasiliedit.png" />

# VGT GeDefense Linux `6.4.3` — *GeDefense Vasili Edition (Community Edition · CE)*
### Локальная суверенная платформа безопасности Linux и защита от шпионского ПО — Your Entenprise System

<sub>*(Примечание: «Entenprise» — умышленная игра слов от нем. «Ente» — «утка» и талисмана Sir Quacksec 🦆)*</sub>

[![License](https://img.shields.io/badge/License-AGPL--3.0--only-blue?style=for-the-badge)](https://www.gnu.org/licenses/agpl-3.0)
[![Version](https://img.shields.io/badge/Version-6.4.3-orange?style=for-the-badge)](RELEASE-NOTES.md)
[![Edition](https://img.shields.io/badge/Edition-Vasili_Edition_%C2%B7_CE-ff6f61?style=for-the-badge)](#13--лицензирование-и-редакции)
[![Status](https://img.shields.io/badge/Stage-Public_Beta_v6.4.3-yellow?style=for-the-badge)](BETA-TEST-PLAN.md)
[![Platform](https://img.shields.io/badge/Platform-Linux_x86__64-lightgrey?style=for-the-badge&logo=linux)](docs/INSTALLATION.md)
[![Data Plane](https://img.shields.io/badge/Data_Plane-Rust_eBPF%2FXDP%2FLSM-red?style=for-the-badge&logo=rust)](docs/ARCHITECTURE.md)
[![Control Plane](https://img.shields.io/badge/Control_Plane-Go_1.27-00ADD8?style=for-the-badge&logo=go)](docs/ARCHITECTURE.md)
[![Core](https://img.shields.io/badge/Core-Static--PIE_musl-blueviolet?style=for-the-badge)](docs/ANTISPYWARE.md)
[![Crypto](https://img.shields.io/badge/Evidence-Ed25519%2FAES--256--GCM-gold?style=for-the-badge)](docs/SECURITY-MODEL.md)
[![HardRed 6.4.3](https://img.shields.io/badge/VGT_HardRed_6.4.3-92.00%2F100_PASS-brightgreen?style=for-the-badge)](benchmarks/vgt-hardred-6.4.3/FINAL_HARDRED_AND_GOTESTWAF_6.4.3.md)
[![GoTestWAF](https://img.shields.io/badge/GoTestWAF-89.93%25_(0%25_FP)-brightgreen?style=for-the-badge)](benchmarks/vgt-hardred-6.4.3/FINAL_HARDRED_AND_GOTESTWAF_6.4.3.md)
[![VGT](https://img.shields.io/badge/VGT-VisionGaiaTechnology-cyan?style=for-the-badge)](https://visiongaiatechnology.de)

**СЕТЕВАЯ ЗАЩИТА НА УРОВНЕ ЯДРА · ХОСТОВЫЙ XDR · АНТИШПИОНСКАЯ ЗАЩИТА `AP-0`–`AP-9` · ЗАШИФРОВАННЫЕ ДОКАЗАТЕЛЬСТВА · ОБРАТИМЫЙ ХАРДЕНИНГ · БЕЗ ОБЛАЧНОЙ ПАНЕЛИ**

<img width="260" height="358" alt="Sir Quacksec — VGT" src="https://github.com/user-attachments/assets/1ce4d172-df4f-49a5-aaa1-dd24074b8073" />

<br />

🌐 **Languages / Sprachen / Языки / 语言:**  
[English](README.md) · [Deutsch](README.de.md) · **Русский** · [中文 (简体)](README.zh.md)

<br />

⬇️ **Официальные установщики и доказательства v6.4.3:**  
[**OneClick-установщик (`.run`)**](https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.3/VGT_GeDefense_V6_6.4.3_OneClick.run) · [`.sha256`](https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.3/VGT_GeDefense_V6_6.4.3_OneClick.run.sha256) · [**Desktop Tray (`.run`)**](https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.3/GeDefense-6.4.3-Desktop-OneClick.run) · [`.sha256`](https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.3/GeDefense-6.4.3-Desktop-OneClick.run.sha256) · [**Исходники (`.zip`)**](https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.3/VGT_GeDefense_V6_6.4.3_Source.zip) · [**Релиз v6.4.3**](https://github.com/visiongaiatechnology/gedefense/releases/tag/v6.4.3) · [**Бенчмарки (`6.4.3`)**](benchmarks/vgt-hardred-6.4.3/FINAL_HARDRED_AND_GOTESTWAF_6.4.3.md)

<br />

<img width="1280" alt="GeDefense: Real Security, Many Feathers" src="https://github.com/user-attachments/assets/dc56735e-b2b2-45c9-a363-97554a92ae0a" />

</div>

---

## 01 · Быстрая навигация

| Раздел | Содержание | Ссылка |
|---|---|---|
| 02 · **Краткий обзор** | Суверенная платформа безопасности Linux и статус готовности | [Обзор](#02--краткий-обзор-executive-overview) |
| 03 · **Новое в 6.4.3** | Калибровка L7 WAF (GoTestWAF `89.93%`), изоляция `capture-helper`, фиксы RansomSensor/XDR/TOCTOU и PQC | [Release Notes](RELEASE-NOTES.md) · [Бенчмарки 6.4.3](benchmarks/vgt-hardred-6.4.3/FINAL_HARDRED_AND_GOTESTWAF_6.4.3.md) |
| 04 · **Основные возможности** | Сеть XDP, L7 WAF, XDR, Vault от шифровальщиков, аудит | [Возможности](#04--основные-возможности) |
| 05 · **Архитектура безопасности** | 7 уровней, 4 домена доверия и изоляция веб-сигналов | [Архитектура](docs/ARCHITECTURE.md) |
| 06 · **Результаты бенчмарков** | HardRed `6.4.3` (`92.00 ± 1.40 · PASS`), 7 дисциплин и GoTestWAF (`89.93% / 0% FP`) | [Отчёт 6.4.3](benchmarks/vgt-hardred-6.4.3/FINAL_HARDRED_AND_GOTESTWAF_6.4.3.md) |
| 07 · **Верификация и автотесты** | `2 709+` автотестов, `97 686` строк тестов, покрытие `go test -cover` и команды проверки | [Верификация](#07--верификация-автотесты-и-покрытие-кода) |
| 08 · **Установка** | Требования, подписанные `.run`-установщики и откат | [Установка](docs/INSTALLATION.md) |
| 09 · **Конфигурация и эксплуатация** | `Observe`, `Canary`, `Enforce`, `Degraded` и Emergency Stop | [Конфигурация](docs/CONFIGURATION.md) |
| 10 · **Модель безопасности и ограничения** | Границы доверия, требования ядра и подтверждённые пределы `6.4.3` | [Модель безопасности](docs/SECURITY-MODEL.md) |
| 11 · **Ресурсы для разработчиков** | Полный индекс документации и экосистема GeDefense | [Руководство разработчика](docs/DEVELOPER-GUIDE.md) |
| 12 · **История релизов** | Сводная таблица версий (`6.4.3` → `6.0.0`) | [CHANGELOG.md](CHANGELOG.md) |
| 13 · **Лицензирование и редакции** | **CE** (`AGPL-3.0-only` для всех, вкл. коммерцию), **Business** (без AGPL, CLA) и **Mil** | [Лицензирование и редакции](#13--лицензирование-и-редакции) |
| 14 · **Атрибуция и компоненты** | Сторонние библиотеки и лицензии открытых баз данных | [THIRD-PARTY-LICENSES.md](THIRD-PARTY-LICENSES.md) |

---

## 02 · Краткий обзор (Executive Overview)

**GeDefense Linux `6.4.3` (*GeDefense Vasili Edition · CE*)** — это **локально-суверенная платформа безопасности Linux**, объединяющая сетевую фильтрацию eBPF/XDP на уровне ядра, нативный L7 WAF на Go, поведенческий XDR хоста, 10-уровневую защиту от шпионского ПО и руткитов (`AP-0`–`AP-9`), обратимое ужесточение `sysctl` и журнал криминалистических доказательств с подписью ML-DSA-87 (Ed25519 V1 — только в явном окне dual-verify) — **без облачной панели управления** и с нативным серверлесс A/B-офлайн-апдейтером.

```text
Традиционные стеки (iptables + auditd + fail2ban + WAF-прокси + облачный SIEM)
  Разрозненные демоны -> отсутствие единого состояния, ~1,8–2,5 GiB RAM, медленная реакция
  Правила как доверие -> ложные срабатывания вызывают самоблокировки
  Облачная телеметрия -> конфиденциальный контекст хоста покидает сервер

VGT GeDefense Linux 6.4.3 (Vasili Edition · CE)
  Rust no_std eBPF/XDP + BPF-LSM -> отброс атак и запрещённых syscall прямо в ядре
  Static-PIE musl Core (UID 0)   -> иммунитет к LD_PRELOAD, изоляция pidfd, AES-GCM Vault
  Loopback Go Control (0 Cap)    -> XDR/SBC-корреляция, L7 WAF (89.93% GoTestWAF), FIM, TUF-фиды
  ML-DSA-87 (V2) + AES-GCM журнал -> неизменяемые доказательства и откат (~70,9 MiB RSS)
```

> [!IMPORTANT]
> **Статус Public Beta (`v6.4.3`) · Независимый внешний аудит не проводился:**  
> GeDefense Linux `6.4.3` (*Vasili Edition · CE*) находится в статусе **Public Beta**. С момента выхода `v6.3.0` (`2026-11-26`, ~3 недели) стек работает в продуктивной эксплуатации на **нескольких серверах первой стороны (first-party) VisionGaiaTechnology**; однако **независимый внешний аудит безопасности не проводился**. Поэтому ниже открыто представлен весь стенд и режим **BYOW** для самостоятельного воспроизведения третьими лицами. На новом хосте система всегда стартует безопасно в режиме `observe` и требует проверки ядра (`lsm=...,bpf`), XDP-драйвера, systemd/IPC, Management Allowlist и прочтения [`SECURITY.md`](SECURITY.md) перед включением `enforce`.

---

## 03 · Новое в `6.4.3`

### 🛡️ Новое в 6.4.3 — калибровка L7 WAF, изоляция границ и self-audit hardening

- **Калибровка L7 WAF и разделение 403/429:** High-confidence детекторы (`SQLI`, `XSS`, `SSTI`, `NOSQL`, `SSI`, `XXE`, `CMD`, `PATH`, `ENCODING.OVERLONG_UTF8`) откалиброваны на блок-порог `≥ 90` и ускорены префильтрами (`GoTestWAF`: **`89,93 %`** при **`0,00 %` FP** и `0` артефактах `429`); добавлены `URLPath`-сегментный разбор/Base64Flat с `/` и `+`, а `L7.XSS.ACTIVE_URI` сделан контекстно-зависимым.
- **Закрытие границ изоляции (`Self-Audit 6.4.3`):** строгая изоляция `gedefense-capture-helper` (отдельный пользователь, `InaccessiblePaths` к ключам Core/Storage), устранение TOCTOU в `gedefense-access-secret-copy`, пересмотр trust-списков `RansomSensor` (убраны интерпретаторы/компиляторы из полного обхода, групповой freeze без обхода через одного участника), упреждающая ротация журнала инцидентов и персистентный TTL для `Temporary-Allowlist`.
- **Постквантовая криптография (ML-DSA-87 + SLH-DSA) и Core-IPC `VGT4`:** подписи рантайма на ML-DSA-87 (FIPS 204), гибридный root-of-trust (ML-DSA-87 + SLH-DSA-SHAKE-256s, FIPS 205), KMAC256/HMAC-SHA-512 KDF/MAC и бинарный `VGT4` без SHA-256-fallback.
- **Продуктивная обкатка:** с версии `v6.3.0` (`2026-11-26`, ~3 недели) работает в продакшене на нескольких серверах первой стороны (first-party) VisionGaiaTechnology; исправления `6.4.3` вытекают напрямую из живой телеметрии и внутреннего аудита.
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

## 06 · Результаты бенчмарков (`VGT HardRed 6.4.3` и `GoTestWAF`)

**`VGT HardRed`** — это воспроизводимый тестовый стенд с открытым исходным кодом ([`visiongaiatechnology/redhard`](https://github.com/visiongaiatechnology/redhard)), который объединяет общепризнанные независимые наборы атак и инструментов нагрузки в единый прогон на изолированных по снэпшотам ВМ **Ubuntu 24.04 (4 vCPU, 4 GiB RAM, NGINX + PHP 8.3-FPM)**:
- **Веб/WAF:** `Wallarm GoTestWAF` (`675` TP + `141` benign-запросов) и `OWASP CRS go-ftw`
- **Ядро, XDR и Anti-Spyware:** `CNCF Falco event-generator`, `Red Canary Atomic Red Team`, нативные Go-пробы (`S16–S20`)
- **Вредоносное ПО и комплаенс:** `ClamAV testfiles` и `CISOfy Lynis`
- **Производительность и нагрузка:** `Sysbench`, `FIO` и HTTP-нагрузочные тесты (RPS, `p95`-латентность, `RSS`)

Все актуальные системы ниже прошли **`3×` независимых прогона (`μ ± σ`)** со свежим откатом снэпшота между запусками. Исключения (`n=1`): **`SafeLine CE 9.4.7`** (#2) и **`Baseline Ubuntu 24.04`** приведены как неизменённые контрольные замеры от `2026-12-06` (`n=1`).

### A. Победители по всем 7 дисциплинам (`HardRed 6.4.3`)

| Дисциплина | Победитель | Результат победителя | 2-е место | Разрыв |
|---|---|---:|---|---:|
| **1. L7 WAF (сводный балл)** | **GeDefense `6.4.3`** | **`99.52`** | `OSS + SafeLine 9.4.7` (`87.56`) | `+11.96` |
| **2. GoTestWAF (`403`-only, `0`×`429`)** | **GeDefense `6.4.3`** | **`89.93% TP` / `0.00% FP`** | `OSS + SafeLine 9.4.7` (`53.19% TP` / `0.00% FP`) | `+36.74 п.п.` |
| **3. Сетевой IDS / XDP (`NetIDS`)** | **GeDefense `6.4.3`** | **`75.83`** | `OSS + SafeLine 9.4.7` (`39.17`) | `+36.66` |
| **4. Хостовый Endpoint XDR** | **GeDefense `6.4.3`** | **`95.32`** | `SafeLine` / `Baseline` (`16.96`) | `+78.36` |
| **5. Anti-Spyware (`S16–S20`)** | **GeDefense `6.4.3`** | **`96.00`** | Все конкуренты (`7.50`) | `+88.50` |
| **6. Вредоносное ПО (`Malware`)** | **GeDefense `6.4.3`** | **`95.56`** | `OSS-Stack` / `SafeLine` (`32.50`) | `+63.06` |
| **7. Комплаенс (`CISOfy Lynis`)** | **GeDefense `6.4.3`** | **`86.00`** | `Baseline` (`78.00`) | `+8.00` |

### B. Общий рейтинг 7 систем (`HardRed 6.4.3 · μ ± σ`)

| Место | Система | Версия стека | Прогоны | Scope | In-Scope Eff. | Итог (`μ ± σ`) | A1: Eff. | A2: FP | A3: Lat. | A4: Load | RPS | p95 (мс) | RSS (MiB) | Гейт |
|---:|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| **1** | **GeDefense Linux** | `6.4.3 (1215b30, Hybrid-PQC)` | `n=3` | `100.0%` | **`92.46`** | **`92.00 ± 1.40`** | **`92.46`** | **`100.00`** | **`87.44`** | `86.04` | `454.9` | `30.25` | `70.9` | **`PASS`** |
| 2 | **SafeLine CE** *(контроль `2026-12-06`)* | `SafeLine CE 9.4.7` *(без изменений)* | `n=1` | `45.5%` | `56.79` | `50.41` | `35.78` | `100.00` | `27.69` | `58.50` | `381.9` | `37.94` | `967.1` | `PASS` |
| 3 | **Wazuh** | `Wazuh v4.14.11 + auditd 3.1.2` | `n=3` | `81.8%` | `22.83` | `49.33 ± 0.30` | `22.83` | `100.00` | `20.29` | `100.00` | `269.0` | `67.72` | `57.7` | `PASS` |
| 4 | **OSS + SafeLine** | `SafeLine 9.4.7 + Suricata 8.0.8 + Tetragon 1.8.0 + ClamAV 1.5.5 + Fail2Ban 1.0.2` | `n=3` | `90.9%` | `37.58` | `49.21 ± 0.03` | `37.58` | `57.14` | `29.35` | `100.00` | `262.5` | `54.23` | `2518.3` | `PASS` |
| 5 | **OSS-Stack** | `ModSecurity 3.0.12 (CRS 3.3.5) + Suricata 8.0.8 + Tetragon 1.8.0 + ClamAV 1.5.5 + Fail2Ban 1.0.2` | `n=3` | `90.9%` | `31.64` | `47.28 ± 0.04` | `31.64` | `57.14` | `33.10` | `100.00` | `270.8` | `48.98` | `1487.8` | `FAIL` |
| Ref | **Baseline** *(контроль `2026-12-06`)* | `Ubuntu 24.04 + Nginx 1.24.0` *(без изменений)* | `n=1` | `100.0%` | `17.20` | `46.01` | `17.20` | `100.00` | `16.37` | `100.00` | `462.2` | `24.30` | `35.4` | `CONDITIONAL` |
| 6 | **CrowdSec** | `CrowdSec v1.8.3 + Firewall-Bouncer 0.0.38 + Nginx-Bouncer 1.2.2` | `n=3` | `36.4%` | `22.06` | `41.32 ± 0.00` | `14.05` | `100.00` | `0.00` | `100.00` | `598.1` | `22.18` | `240.8` | `PASS` |

> [!NOTE]
> **Прозрачность методики, расчёт `In-Scope Eff.` и честные ограничения:**  
> - **Справедливость ролей:** **Wazuh** (HIDS/SIEM) и **CrowdSec** (анализатор логов / IP-баунсер) по своей природе не являются inline L7 WAF. Их `0` в GoTestWAF отражает границу их класса задач, а не качество работы в их основной роли.  
> - **Как вычисляется `In-Scope Eff.` (и почему `Baseline` набирает `46.01`):** Веса доменов `A1` равны `waf=0.20`, `netids=0.15`, `endpoint=0.28`, `antispyware=0.20`, `malware=0.07`, `compliance=0.10`. Столбец `In-Scope Eff.` делит взвешенную сумму **только доменов `IN_SCOPE`** на сумму их весов. При расчёте же `A1` домены `NOT_IN_SCOPE` получают балл базовой незащищённой ВМ Ubuntu (`endpoint=16.96`, `antispyware=7.50`, `malware=0.00`):  
>   - **SafeLine CE** (`4/6` доменов, сумма весов `0.52`, исключены `endpoint` и `antispyware`): `29.53 / 0.52 = 56.79` (`In-Scope Eff.`); для `A1` добавляется базовый вклад `0.28×16.96 + 0.20×7.50 = 6.25`, итого `29.53 + 6.25 = 35.78`.  
>   - **CrowdSec** (`3/6` доменов, сумма весов `0.45`, исключены `endpoint`, `antispyware` и `malware`): `(0.20×7.50 + 0.15×7.50 + 0.10×73.00) / 0.45 = 22.06` (`In-Scope Eff.`); при полном заполнении базовыми очками `A1 = 14.05`.  
>   - **Wazuh / OSS-Stack / OSS+SafeLine** покрывают все `6/6` доменов (`1.00`), поэтому `In-Scope Eff. == A1`.  
>   - Чистый **`Baseline` (`46.01`)** обходит `CrowdSec` по общему баллу, так как при отсутствии защиты даёт `0` ложных срабатываний (`A2 = 100.00`) и `0` накладных расходов (`A4 = 100.00`), тогда как `CrowdSec` имеет `0.00` по `A3` (задержка реакции).  
> - **Калибровка GoTestWAF и настройки конкурентов:** Детекторы L7 в `GeDefense 6.4.3` были откалиброваны непосредственно на корпусе GoTestWAF (отдельного «невидимого» hold-out-корпуса WAF в этом прогоне нет). Конкуренты запускались в **конфигурациях по умолчанию из коробки**, включая `modsecurity-crs 3.3.5-2` (Paranoia Level 1 без ручных исключений и без апгрейда до CRS 4.x).  
> - **Независимое воспроизведение (BYOW):** Поскольку **VGT** проектировал `HardRed` и выборку доменов самостоятельно, мы прямо приглашаем сторонних исследователей проверить или оспорить цифры через собственный **BYOW-корпус** на базе [`visiongaiatechnology/redhard`](https://github.com/visiongaiatechnology/redhard).

### C. Выделенный прогон `GoTestWAF` (`403`-only, `0` артефактов `429`)

*Раздельные фазы TP/TN со сбросом состояния между ними и строгим флагом `--blockStatusCodes 403` (`rate_limited_total = 0` для всех участников).*

| Система | Общее детектирование (TP) | API Security | Application Security | False Positives (TN-фаза) |
|---|---:|---:|---:|---:|
| **GeDefense `6.4.3`** | **`607 / 675` (`89.93%`)** | **`14 / 14` (`100.0%`)** | **`593 / 657` (`90.3%`)** | **`0 / 141` (`0.00%`)** |
| **OSS + SafeLine `9.4.7`** | `359 / 675` (`53.19%`) | `6 / 13` (`46.2%`) | `353 / 650` (`54.3%`) | `0 / 141` (`0.00%`) |
| **OSS-Stack (`ModSecurity 3.0.12 / CRS 3.3.5`)** | `231 / 675` (`34.22%`) | `2 / 14` (`14.3%`) | `229 / 660` (`34.7%`) | `33 / 141` (`23.40%`) |
| **Wazuh `v4.14.11`** *(HIDS/SIEM)* | `0 / 675` (`0.00%`) | `0 / 12` | `0 / 660` | `0 / 141` (`0.00%`) |
| **CrowdSec `v1.8.3`** *(Log/IP-Bouncer)* | `0 / 675` (`0.00%`) | `0 / 12` | `0 / 660` | `0 / 141` (`0.00%`) |

---

## 07 · Верификация, автотесты и покрытие кода

- 📁 **Полный сводный отчёт `6.4.3`:** [`benchmarks/vgt-hardred-6.4.3/FINAL_HARDRED_AND_GOTESTWAF_6.4.3.md`](benchmarks/vgt-hardred-6.4.3/FINAL_HARDRED_AND_GOTESTWAF_6.4.3.md) · **Архив `6.4.0`:** [`benchmarks/vgt-hardred-6.4.0/`](benchmarks/vgt-hardred-6.4.0/)

### Измеренный объём автотестов и покрытие `go test -cover`

| Компонент / метрика | Измеренное значение | Примечания |
|---|---:|---|
| **Go (`*_test.go`)** | `382` файла · `92 928` строк · `2 081` `Test`/`Benchmark`/`Fuzz` | `go test -cover ./...` (Go userspace) |
| **Rust (`#[test]`)** | `628` тестов | `common`, `core`, `cell-helper` |
| **`scripts/tests` & `desktop/tray/tests`** | `14` файлов (`3 076` строк) + `4` файла (`1 682` строк) | Всего (Go + Scripts + C++): **`97 686` строк**, **`2 709+` автотестов** |
| **Покрытие `control` / `gateway`** | **`68.8%`** / **`67.4%`** | Движок L7 WAF, XDR, API, FIM, RBAC |
| **Покрытие `pqc` / `pqc/slhdsa` / `releasekey`** | **`90.6%`** / **`97.0%`** / **`84.3%`** | ML-DSA-87, SLH-DSA-SHAKE-256s, реестр ключей |
| **Покрытие `updater` / `bundletool` / `release-sign`** | **`67.6%`** / **`69.3%`** / **`66.7%`** (`gedefense-updater` **`73.7%`**) | A/B-обновление, проверка бандлов и подписи |

> *Примечание:* пути ядра на Rust eBPF (`XDP`/`LSM`/`RansomSensor`) не измеряются через `go test -cover` в userspace; они проверяются тестами Rust, верификатором ядра и стендовыми прогонами ВМ в `HardRed`.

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
wget https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.3/VGT_GeDefense_V6_6.4.3_OneClick.run
wget https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.3/VGT_GeDefense_V6_6.4.3_OneClick.run.sha256
sha256sum --check VGT_GeDefense_V6_6.4.3_OneClick.run.sha256
chmod 0700 VGT_GeDefense_V6_6.4.3_OneClick.run
sudo ./VGT_GeDefense_V6_6.4.3_OneClick.run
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
- **Подтверждённые ограничения `6.4.3`:** Без кластерной mesh-синхронизации, без QUIC-оффлоадинга и TLS-дешифрования, не заменяет защиту от объёмного DDoS на уровне провайдера, не даёт гарантий при уже скомпрометированном root-ядре. `AS-S16` и `AS-S17` по умолчанию работают как `DETECTED_ONLY` (жёсткое отключение `io_uring` — опционально через `kernel.io_uring_disabled`), `Feed Auto-Enforce`/`Emergency Lockdown`/`Witness`/`Chameleon` остаются опциональными, а мост WordPress находится в статусе alpha ([`SECURITY.md`](SECURITY.md)). GeDefense `v6.4.3` находится в статусе **Public Beta**; независимый внешний аудит безопасности на данный момент **не проводился**. С версии `v6.3.0` (`2026-11-26`, ~3 недели) стек работает в продуктивной эксплуатации на нескольких серверах первой стороны (first-party) VisionGaiaTechnology; проверка третьими лицами на независимых стендах прямо приветствуется.

> 📘 **Подробная модель безопасности и ограничения:** [`docs/SECURITY-MODEL.md`](docs/SECURITY-MODEL.md) · [`SECURITY.md`](SECURITY.md)

---

## 11 · Ресурсы для разработчиков и исследователей

| Ресурс | Назначение | Ссылка |
|---|---|---|
| **Архитектура** | Схема доменов доверия и полная спецификация (`4 400+` строк) | [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) · [`ARCHITECTURE.md`](ARCHITECTURE.md) |
| **Anti-Spyware** | Подробное описание `AP-0`–`AP-9` и API счётчики | [`docs/ANTISPYWARE.md`](docs/ANTISPYWARE.md) |
| **Безопасность и криптография** | Инварианты, криптопрофиль и ограничения `6.4.3` | [`docs/SECURITY-MODEL.md`](docs/SECURITY-MODEL.md) · [`CRYPTOGRAPHY.md`](CRYPTOGRAPHY.md) |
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
| **`v6.4.3`** *(Текущий)* | `2026-12-15` | *Vasili Edition · CE (Public Beta)*, калибровка L7 WAF (`89,93 %` GoTestWAF при `0 %` FP), изоляция `capture-helper`, фикс `XDR`/RansomSensor-доверия, ротация журнала инцидентов, фиксы TOCTOU/Allowlist-TTL, полный HardRed `6.4.3` (`92.00 ± 1.40`) | [`CHANGELOG.md`](CHANGELOG.md) · [`RELEASE-NOTES.md`](RELEASE-NOTES.md) · [`benchmarks/vgt-hardred-6.4.3/FINAL_HARDRED_AND_GOTESTWAF_6.4.3.md`](benchmarks/vgt-hardred-6.4.3/FINAL_HARDRED_AND_GOTESTWAF_6.4.3.md) |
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
| **CE — Community Edition** *(Vasili Edition)* | **Все пользователи (домашнее, открытое и коммерческое использование):** разрешено также для компаний и продакшн-серверов при соблюдении обязательств `AGPL-3.0-only` по раскрытию исходного кода | **`AGPL-3.0-only`** ([`LICENSE`](LICENSE)) — полная открытая функциональность без искусственных ограничений | **Бесплатно (`0 €`)** |
| **Business Edition** | **Компании и коммерческая инфраструктура (опциональная проприетарная альтернатива):** для организаций, которым нужна лицензия без копилефт-требований `AGPL-3.0`, интеграция, поддержка и SLA | Коммерческое лицензионное соглашение (VGT, без копилефта AGPL) | **Цена по запросу** |
| **Mil Edition** | **Государственные органы, ведомства и критическая / изолированная (air-gapped) инфраструктура** | Специальный проектный контракт для госсектора | **Цена по запросу** |

> 📜 **Вклад в проект и двойное лицензирование:** Чтобы VGT могла предлагать **Business Edition** и **Mil Edition** без копилефт-требований `AGPL-3.0` наряду с открытой `AGPL-3.0-only` Community Edition, все права на код должны принадлежать VGT. Внешние контрибьюторы подписывают **Contributor License Agreement (CLA) с передачей прав**, прежде чем их изменения будут приняты в основную ветку.

> 📬 **Запросы по Business и Mil:** Обращайтесь в **VisionGaiaTechnology (VGT)** через [visiongaiatechnology.de](https://visiongaiatechnology.de) для индивидуальной оценки, доработок и согласования условий.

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
