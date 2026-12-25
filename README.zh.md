<div align="center">

<img width="320" alt="GeDefense Linux 7.0.0 — Community Edition (CE)" src="docs/assets/vasiliedit.png" />

# VGT GeDefense Linux `7.0.0` (Public Beta) — *Community Edition (CE)*
### 本地主权 Linux 安全架构与反间谍防御 — Your Entenprise System 🦆

<sub><em>“Entenprise” 是 VGT 吉祥物 Sir Quacksec 的幽默梗，底层安全工程完全严肃。</em></sub>

[![Version](https://img.shields.io/badge/Version-7.0.0-d4b47c?style=for-the-badge)](CHANGELOG.md)
[![Edition](https://img.shields.io/badge/Edition-Community_Edition_(CE)-8b5cf6?style=for-the-badge)](#14--许可与版本)
[![License](https://img.shields.io/badge/License-AGPL--3.0--only-2563eb?style=for-the-badge)](LICENSE)
[![HardRed 1.3](https://img.shields.io/badge/HardRed_1.3-95.09%2F100_PASS-10b981?style=for-the-badge)](benchmarks/vgt-hardred-7.0.0/)

<br />

🌐 **Languages / Sprachen / Языки / 语言:**  
[English](README.md) · [Deutsch](README.de.md) · [Русский](README.ru.md) · **中文 (简体)**

<br />

⬇️ **官方 v7.0.0 安装包、伴侣应用与基准报告:**  
[**OneClick 安装包 (`.run`)**](https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/VGT_GeDefense_V6_7.0.0_OneClick.run) · [`.sha256`](https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/VGT_GeDefense_V6_7.0.0_OneClick.run.sha256) · [**桌面托盘 (`.run`)**](https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/GeDefense-7.0.0-Desktop-OneClick.run) · [`.sha256`](https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/GeDefense-7.0.0-Desktop-OneClick.run.sha256) · [**A/B 更新包 (`.tar.gz`)**](https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/VGT_GeDefense_V6_7.0.0_AB-Update.tar.gz) · [`.sha256`](https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/VGT_GeDefense_V6_7.0.0_AB-Update.tar.gz.sha256) · [**Guardian App Alpha (`.apk`)**](https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/VGT_GeDefense_Guardian_0.1.0-alpha.1.apk) · [`.sha256`](https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/VGT_GeDefense_Guardian_0.1.0-alpha.1.apk.sha256) · [**源码包 (`.zip`)**](https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/VGT_GeDefense_V6_7.0.0_Source.zip) · [**v7.0.0 发布页**](https://github.com/visiongaiatechnology/gedefense/releases/tag/v7.0.0) · [**基准测试 (`7.0.0`)**](benchmarks/vgt-hardred-7.0.0/)

<br />

<img width="1280" alt="GeDefense V7.0.0 — Obsidian Champagne 概览 (2K UI 预览)" src="docs/assets/screenshots/01-overview-home.png" />

<table>
  <tr>
    <td width="50%"><img alt="GeDefense V7 — 18 模块状态矩阵 (2K UI 预览)" src="docs/assets/screenshots/02-overview-home-full.png" /></td>
    <td width="50%"><img alt="GeDefense V7 — Statistic 世界威胁地图 (2K UI 预览)" src="docs/assets/screenshots/04-statistic-threat-map.png" /></td>
  </tr>
  <tr>
    <td width="50%"><img alt="GeDefense V7 — 首次启动主题画廊 (2K UI 预览)" src="docs/assets/screenshots/07-welcome-gallery.png" /></td>
    <td width="50%"><img alt="GeDefense V7 — 登录页 (2K UI 预览)" src="docs/assets/screenshots/12-login-page.png" /></td>
  </tr>
</table>

<sub><em>UI 预览 — 在隔离 V7 UI 沙盒中以原生 2560×1440 (2K QHD) 截取，仅含合成演示数据。其他主题预览：<a href="docs/assets/screenshots/09-theme-amethyst-sovereign.png">Amethyst Sovereign (2K)</a>。</em></sub>

</div>

> [!IMPORTANT]
> **全新伴侣应用 — GeDefense Guardian (`0.1.0-alpha.1`, Android):**  
> V7.0.0 配套发布独立**只读、PQC 固定证书的 Android 应用**（无云端、无 Google Play Services、手机无入站端口）。请直接点击上方下载或查看 **[08 · GeDefense Guardian (Android Alpha)](#08--gedefense-guardian-android-alpha)**。

---

## 01 · 快速导航

| 章节 | 内容 | 链接 |
|---|---|---|
| 02 · **概述** | 主权安全架构与 RedHard Pentester 测试说明 | [概述](#02--概述) |
| 03 · **V7.0.0 更新亮点** | 40 包模块化 DAG、Glass Amethyst UI、预配置、PQC、Guardian 与托盘 | [更新](#03--v700-更新亮点) |
| 04 · **核心能力** | XDP、L7 WAF、XDR、`AP-0`–`AP-9`、证据链、Guardian 与托盘 | [能力](#04--核心能力) |
| 05 · **安全架构** | 交互式 Mermaid 架构图与信任边界 | [架构](#05--安全架构) |
| 06 · **基准测试** | HardRed `1.3` (`V7.0.0`: `95.09`, `n=1` + `6.4.3`: `92.00 ± 1.40`, `n=3`) 与 GoTestWAF | [基准](#06--基准测试结果vgt-hardred-13-与-gotestwaf) |
| 07 · **验证与完整性** | SHA-256 与混合 PQC 签名、SBOM 与 `VGT-100` | [验证](#07--验证测试与发布完整性) |
| 08 · **Guardian App (Alpha)** | Android 下载、配对步骤与安全提示 | [Guardian Alpha](#08--gedefense-guardian-android-alpha) |
| 09 · **安装** | `OneClick.run` 与桌面托盘 `7.0.0` | [安装](#09--安装) |
| 10 · **配置与运行** | `Observe` → `Canary` → `Enforce`、预配置与防失联回滚 | [配置](#10--配置与运行) |
| 11 · **安全模型与局限** | 信任边界与诚实限制 | [模型](#11--安全模型与局限) |
| 12 · **文档与生态** | 索引与跨平台仓库 | [生态](#12--文档与生态) |
| 13 · **发布历史** | 版本演进 (`v7.0.0` → `v6.0.0`) | [历史](#13--发布历史) |
| 14 · **许可与版本** | **CE** (`AGPL-3.0-only`)、**Business** 与 **Mil** | [许可](#14--许可与版本) |
| 15 · **第三方许可** | 依赖组件与数据集声明 | [声明](#15--第三方许可) |

---

## 02 · 概述

**GeDefense Linux `7.0.0` (*Community Edition · CE*)** 是一款**本地优先的主权 Linux 安全平台**，融合内核态 Rust eBPF/XDP、原生 Go L7 WAF、主机行为 XDR、10 层反间谍防御（`AP-0`–`AP-9`，含 `S20`/`S21`）、可逆系统加固、后量子密码学、只读 P2P 发送端 **GeDefense Guardian** 与签名 Qt6 **桌面托盘** — **无云端控制平面**。

> [!IMPORTANT]
> **Public Beta (`v7.0.0`) · 尚未经过独立第三方审计 · VGT 自有服务器实盘运行（自 `2026-11-26`）：**  
> 本版本为公开测试版（**未经过独立外部安全审计**），已在 VGT 自有生产服务器上连续运行（`2026-12-25` 升级至 **`v7.0.0`**）。安装后默认从 `observe` 安全起步。

> [!WARNING]
> **已在多套环境与源码层面经 [VGT RedHard Pentester](https://github.com/visiongaiatechnology/redhardpentester) 反复测试：**  
> V7.0.0 发布前，`6.4.x` / `6.4.5` 及 V7 源码经 **[VGT RedHard Pentester](https://github.com/visiongaiatechnology/redhardpentester)** 与 **[VGT RedHard](https://github.com/visiongaiatechnology/redhard)** 多次验证。RedHard Pentester 集成经源码审查的 **[FailSafe ARTEX](https://github.com/failsafe-security/artex)**（`v0.3.32-failsafe.3`）以及基于 **[HexStrike AI](https://github.com/0x4m4/hexstrike-ai)**（`v6.0.0`）思想重构并经 `shell=False` 加固的工具目录。注：二者为 VGT 内部测试工具，并非外部审计。
>
> **已在 V7.0.0 修复的关键 `6.4.x`/`6.4.5` 与 V7 审计发现：** `GF-004`（防自封/WP-Cron/自愈）、`GF-006`（CI 供应链固定）、`GF-007`（Airlock HTML 状态机）、`GF-009`（PIE + Full RELRO + stripped + `checksec-gate.sh`）、`BUG-01`（解封清除 Kinetic 状态）、`BUG-02`（HTTP `403` → Kinetic 计数关联）、`BUG-04`（`core.sock` `flock(2)` 与 CLI 参数校验）、`BUG-05`/`OBS-01`（API 提示与批量去重）及 **`FIND-001`–`006`**（水印 data-URI 正则、IPv6 zone/元数据过滤、Witness IMDS 过滤、Preconfig 严格 JSON、Guardian 单设备单流限制、验证令牌后再解码 `ML-DSA-87`；`VGT-AUDIT-20261225-GDV7`: `FAIL=0`，0 未关闭）。

---

## 03 · V7.0.0 更新亮点

- **40 包模块化 Go DAG 与 Rust 子模块：** 严格分层（`L1 → 2a → 2b → 2c → L3 → L4`，0 违规 / 0 白名单），最大 SCC 从 **`192` → `94`**（`−51.0%`）。
- **Obsidian Champagne / Glass Amethyst 暗色 UI：** 3 套深色主题 + `Classic 6.4.5` 回退、金色 `V7` 徽标、可折叠侧栏与固定底栏、全新 `#home` 概览与 `Statistic` 子页、首次启动画廊、设计工作室与本地水印、完整 4 语（`DE`/`EN`/`RU`/`zh-CN`）与严格 CSP。
- **预配置向导与零 MCP 提示词：** 6 套桌面/服务器配置，`staged_observe` 与带 **2–5 分钟防失联自动回滚** 的 `direct_enforce`，生成本地 `AGENTS.md` 提示词（**无 MCP**）。
- **全链路后量子密码学：** `ML-DSA-87` + `SLH-DSA-SHAKE-256s` 混合签名，`KMAC256`，`VGT4` IPC；网关 `:9843` 协商 TLS 1.3 `X25519MLKEM768`，Guardian `:9846` 仅限 PQC。
- **Guardian P2P 发送端 + Android Alpha (`0.1.0-alpha.1`) 与桌面托盘 `7.0.0`。**
- **Test-Mode `block_without_ban`、面板维护识别与反间谍 `S20`/`S21`**（Go `1.27.5`）。

---

## 04 · 核心能力

| 层级 | 能力 | 文档 |
|---|---|---|
| **网络 (eBPF/XDP)** | `sk_buff` 前线速丢包 (250k LPM)、Kinetic、白名单优先、`VERIFY_EMPTY` | [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) |
| **原生 L7 WAF & 模块 A–E** | 零依赖 Go L7 WAF (`89.93%` TP / `0%` FP)、Web 暴露检测、WorkerGuard、`capture-helper`、LPE 防护 | [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) |
| **Host XDR & 反间谍** | `AP-0`–`AP-9`、`CrossView`、`io_uring`、`StyX`、`S20`/`S21`、`pidfd` | [`docs/ANTISPYWARE.md`](docs/ANTISPYWARE.md) |
| **勒索与保险箱** | 熵值/重命名风暴阻断、`FAN_OPEN_EXEC_PERM`、AES-256-GCM Vault | [`docs/SECURITY-MODEL.md`](docs/SECURITY-MODEL.md) |
| **Guardian & 桌面托盘** | 只读 PQC 发送端 (`:9846`)、Android Alpha、Qt6 托盘 `7.0.0` | [§08](#08--gedefense-guardian-android-alpha) · [`desktop/tray/README.md`](desktop/tray/README.md) |

---

## 05 · 安全架构

交互式 Mermaid 图表 *(GitHub 原生支持缩放与平移)*：

```mermaid
flowchart TB
  subgraph EXT["Domain 0 · 外部与管理员客户端"]
    OP["管理浏览器 (TLS 1.3 · X25519MLKEM768)"]
    APP["Guardian Android Alpha / PC (只读 · PQC 固定)"]
    NET["不可信网络流量"]
    TRAY["桌面托盘 7.0.0 (Qt6 · 只读)"]
  end

  subgraph GW["Domain 1 · 公共网关 (UID gedefense-access)"]
    ACC["gedefense-access (:9843) · Argon2id · CSRF · Nonce CSP"]
  end

  subgraph CTRL["Domain 2 · 控制平面 (UID gedefense · 0 Caps)"]
    API["gedefense-control (:9844) · internal/httpapi · 175 路由"]
    L7["L7 WAF (AlertOnly) · XDR/SBC · Preconfig · FIM · TUF"]
    GRD["Guardian P2P (:9846 · 默认关闭 · ML-KEM + ML-DSA-87)"]
    CAP["capture-helper (无密钥访问)"]
    CELL["cell-helper (临时解析隔离)"]
  end

  subgraph CORE["Domain 3 · 特权核心 (UID 0 · Static-PIE musl)"]
    RUST["gedefense-core · flock IPC VGT4 · pidfd · AES-256-GCM Vault"]
  end

  subgraph KERN["Domain 4 · Linux 内核数据面 (Rust no_std eBPF)"]
    XDP["eBPF / XDP 入口 (250k LPM · 白名单优先 · Lockdown)"]
    LSM["BPF-LSM · Titan Exec Gate · CredentialGuard · StyX 出口"]
  end

  OP -->|"HTTPS TLS 1.3"| ACC
  ACC -->|"HMAC 回环"| API
  TRAY -.->|"本地只读套接字"| API
  GRD -->|"单向只读流 (vgt-guardian-msg-v1)"| APP
  API --- L7
  API --- GRD
  CAP -->|"只读遥测"| API
  CELL -->|"受限解析结果"| API
  API <-->|"VGT4 IPC"| RUST
  RUST <-->|"固定 Maps"| XDP
  RUST <-->|"固定 LSM (0x47f)"| LSM
  NET --> XDP
  XDP -->|"过滤后流量"| L7
```

---

## 06 · 基准测试结果（`VGT HardRed 1.3` 与 `GoTestWAF`）

> [!NOTE]
> **样本量说明（`n=1` vs. `n=3`）：** **`V7.0.0`**（**`95.09 / 100 · PASS`**，`n=1`，`2026-12-25`，提交 `19a2388`，`--skip-restore`，预设标签仍显示 `6.4.1-max`）为**单次运行**；吞吐量受 VM 负载（`load_1m = 3.83`）影响，请勿与 `n=3` 对比项作统计定论。竞品与 `6.4.3` 均为 `3` 次运行（`μ ± σ`；`2026-12-06` 未变更基线为 `n=1`）。L7 检测器曾针对 GoTestWAF 语料校准（本次无独立 hold-out 语料）；Wazuh 与 CrowdSec 非内联 L7 WAF。

| 排名 | 系统 | 版本 / 技术栈 | n | Scope | In-Scope Eff. | 总分 | A1 | A2 | A3 | A4 | HTTP RPS | p95 (ms) | RSS (MiB) | Gate |
|---:|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| **★** | **GeDefense Linux** *(最新)* | **`7.0.0`** (`19a2388`) | **1** | 100.0% | **93.75** | **95.09** *(n=1)* | 93.75 | 100.00 | 89.49 | 100.00 | 284.4 | 42.53 | **71.0** | **`PASS`** |
| **1** | **GeDefense Linux** *(`6.4.3`)* | `6.4.3` (`1215b30`) | 3 | 100.0% | 92.46 | **92.00 ± 1.40** | 92.46 | 100.00 | 87.44 | 86.04 | 454.9 | 30.25 | **70.9** | **`PASS`** |
| 2 | **SafeLine CE** *(2026-12-06)* | `9.4.7` | 1 | 45.5% | 56.79 | **50.41** *(n=1)* | 35.78 | 100.00 | 27.69 | 58.50 | 381.9 | 37.94 | 967.1 | `PASS` |
| 3 | **Wazuh** | `v4.14.11` + `auditd 3.1.2` | 3 | 81.8% | 22.83 | **49.33 ± 0.30** | 22.83 | 100.00 | 20.29 | 100.00 | 269.0 | 67.72 | 57.7 | `PASS` |
| 4 | **OSS + SafeLine** | `SafeLine 9.4.7` + OSS | 3 | 90.9% | 37.58 | **49.21 ± 0.03** | 37.58 | 57.14 | 29.35 | 100.00 | 262.5 | 54.23 | 2518.3 | `PASS` |
| 5 | **OSS-Stack** | `ModSec 3.0.12 (CRS 3.3.5)` + OSS | 3 | 90.9% | 31.64 | **47.28 ± 0.04** | 31.64 | 57.14 | 33.10 | 100.00 | 270.8 | 48.98 | 1487.8 | `FAIL` |
| 6 | **Baseline** *(2026-12-06)* | `Ubuntu 24.04` + `Nginx 1.24.0` | 1 | 100.0% | 17.20 | **46.01** *(n=1)* | 17.20 | 100.00 | 16.37 | 100.00 | 462.2 | 24.30 | 35.4 | `CONDITIONAL` |
| 7 | **CrowdSec** | `v1.8.3` + Bouncers | 3 | 36.4% | 22.06 | **41.32 ± 0.00** | 14.05 | 100.00 | 0.00 | 100.00 | 598.1 | 22.18 | 240.8 | `PASS` |

**GoTestWAF (`403`-only, `0 × 429`):** **GeDefense `7.0.0` (`n=1`):** **`607 / 675` (`89.93%` TP), `0 / 141` (`0.00%` FP)** · `6.4.3` (`n=3`): `607/675`, `0/141` · `OSS+SafeLine`: `359/675` (`53.19%`), `0/141` · `OSS-Stack`: `231/675` (`34.22%`), `33/141` (`23.40%` FP).

📁 **报告目录:** [`benchmarks/vgt-hardred-7.0.0/`](benchmarks/vgt-hardred-7.0.0/) · [`benchmarks/vgt-hardred-6.4.3/`](benchmarks/vgt-hardred-6.4.3/)

---

## 07 · 验证、测试与发布完整性

- **`SHA256SUMS` / `.sha256`：** 校验文件**完整性**。
- **混合 `ML-DSA-87` + `SLH-DSA-SHAKE-256s` 签名**（`OneClick.run` 内嵌固定 `pqc-root-keys.json`）：验证**来源真实性**。
- **`build-provenance.json` + `sbom.spdx.json`：** 记录确定性构建（`go1.27.5`、`rust 1.97.1`）与依赖。
- **聚焦 `VGT-100` 审计 (`VGT-AUDIT-20261225-GDV7`)：** `34/91` 通过、`9` 不适用、**`FAIL=0`**、0 未关闭问题；其余 `57` 项未在本轮覆盖，诚实标注为 **`NOT_TESTED`**。

---

## 08 · GeDefense Guardian (Android Alpha)

[**`VGT_GeDefense_Guardian_0.1.0-alpha.1.apk`**](https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/VGT_GeDefense_Guardian_0.1.0-alpha.1.apk) · [**`.sha256`**](https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/VGT_GeDefense_Guardian_0.1.0-alpha.1.apk.sha256)

独立只读 Android 伴侣应用（无 AndroidX / Play Services，内嵌 Go `1.27.5` `libvgt_guardian_client.so` 与 `AndroidKeyStore` AES-256-GCM）。仅支持 **服务器/PC → 手机/PC** 单向流。

**配对步骤：** (1) 在 V7 控制台开启 **`Guardian-App`** 并填入地址（默认关闭） → (2) 放行 TCP **`9846`** 或使用 VPN/LAN → (3) 点击开启 **120 秒**一次性配对窗口 → (4) 手机扫码或导入 `.vgtg.json`（本地生成 `ML-DSA-87` 密钥） → (5) 接收静默状态通知；可随时一键吊销。

> [!CAUTION]
> **Alpha 安全提示 (`0.1.0-alpha.1`)：** 早期测试版（Debug 签名，尚未经外部审计）。配对二维码与 `.vgtg.json` 属于临时机密（120 秒有效、仅限一次、最多 3 次失败），切勿外泄截图。应用严格只读，无法向服务器下发任何命令。

---

## 09 · 安装

```bash
# 1) GeDefense Linux V7.0.0
wget https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/VGT_GeDefense_V6_7.0.0_OneClick.run
wget https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/VGT_GeDefense_V6_7.0.0_OneClick.run.sha256
sha256sum --check VGT_GeDefense_V6_7.0.0_OneClick.run.sha256
chmod 0700 VGT_GeDefense_V6_7.0.0_OneClick.run
sudo ./VGT_GeDefense_V6_7.0.0_OneClick.run

# 2) 可选：Qt6 桌面托盘 7.0.0
wget https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/GeDefense-7.0.0-Desktop-OneClick.run
wget https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/GeDefense-7.0.0-Desktop-OneClick.run.sha256
sha256sum --check GeDefense-7.0.0-Desktop-OneClick.run.sha256
chmod 0755 GeDefense-7.0.0-Desktop-OneClick.run
./GeDefense-7.0.0-Desktop-OneClick.run
```

> 📘 **完整指南:** [`docs/INSTALLATION.md`](docs/INSTALLATION.md)

---

## 10 · 配置与运行

默认在 **`observe`** 安全启动，提供 V7 预配置向导（6 套配置、`staged_observe` / 带 2–5 分钟防失联回滚的 `direct_enforce` 及零 MCP `AGENTS.md` 提示词）。详见 [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md)。

---

## 11 · 安全模型与局限

发布私钥离线保存（`docs/security/RELEASE-KEYS.md`）；BPF-LSM 依赖 `/sys/kernel/security/lsm` 中的 `bpf`。不支持集群网格、MITM TLS 解密或上游 ISP 带宽级 DDoS 清洗。`Witness`、`Parser Cells`、`Emergency Lockdown`、`Chameleon` 与 `Guardian` 默认关闭。WordPress 桥接仍为 Alpha（[`SECURITY.md`](SECURITY.md)）。

---

## 12 · 文档与生态

[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) · [`docs/ANTISPYWARE.md`](docs/ANTISPYWARE.md) · [`docs/architecture/GUARDIAN-SPEC.md`](docs/architecture/GUARDIAN-SPEC.md) · [`desktop/tray/README.md`](desktop/tray/README.md) · [`docs/security/CRYPTOGRAPHY.md`](docs/security/CRYPTOGRAPHY.md) · [`redhardpentester`](https://github.com/visiongaiatechnology/redhardpentester) · [`redhard`](https://github.com/visiongaiatechnology/redhard)

---

## 13 · 发布历史

- **`v7.0.0` (`2026-12-25`, 当前):** *Community Edition · CE* — 40 包 DAG (`192→94`)、Glass Amethyst UI、预配置向导、PQC、Guardian P2P + Android Alpha、桌面托盘 `7.0.0`、HardRed `95.09` (`n=1`)、修复 `GF-004/006/007/009`、`BUG-01..05`、`FIND-001..006`
- `v6.4.5` (`2026-12-20`): Kinetic 解封重置、L7→Kinetic、`core.sock` `flock`、A/B 更新修复、Go `1.27.5`、`S20`/`S21`
- `v6.4.3` (`2026-12-15`): L7 WAF 校准 (`89.93%` / `0%` FP)、`gedefense-capture` 隔离、混合 PQC

---

## 14 · 许可与版本

**CE — Community Edition** 使用 **`AGPL-3.0-only`**（[`LICENSE`](LICENSE)，免费 `0 €`，允许遵守 AGPL-3.0 义务的商业使用）。**Business / Mil Edition** 商业/政务授权请通过 [github.com/visiongaiatechnology](https://github.com/visiongaiatechnology) 联系。外部贡献合入前需签署 CLA（按需提供）。

---

## 15 · 第三方许可

详见 [`docs/compliance/THIRD-PARTY-LICENSES.md`](docs/compliance/THIRD-PARTY-LICENSES.md)（`jsVectorMap` MIT、`iplocate` CC BY-SA 4.0、`DB-IP Lite` CC BY 4.0、`sapics` PDDL、`Qt 6` LGPL-3.0、独立 Guardian APK 中的 `ZXing` Apache-2.0）。
