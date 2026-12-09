<div align="center">

<img width="320" alt="GeDefense Linux 6.4.0 — GeDefense Vasili Edition (Community Edition · CE)" src="docs/assets/vasiliedit.png" />

# VGT GeDefense Linux `6.4.2` — *GeDefense Vasili Edition (Community Edition · CE)*
### 本地主权型 Linux 安全织网与反间谍防御系统 — Your Entenprise System

<sub>*(注：“Entenprise” 源自德语 “Ente” [鸭子]，致敬 VGT 吉祥物 Sir Quacksec 🦆)*</sub>

[![License](https://img.shields.io/badge/License-AGPL--3.0--only-blue?style=for-the-badge)](https://www.gnu.org/licenses/agpl-3.0)
[![Version](https://img.shields.io/badge/Version-6.4.2-orange?style=for-the-badge)](RELEASE-NOTES.md)
[![Edition](https://img.shields.io/badge/Edition-Vasili_Edition_%C2%B7_CE-ff6f61?style=for-the-badge)](#13--许可与版本体系)
[![Status](https://img.shields.io/badge/Stage-Public_Beta_v6.4.2-yellow?style=for-the-badge)](BETA-TEST-PLAN.md)
[![Platform](https://img.shields.io/badge/Platform-Linux_x86__64-lightgrey?style=for-the-badge&logo=linux)](docs/INSTALLATION.md)
[![Data Plane](https://img.shields.io/badge/Data_Plane-Rust_eBPF%2FXDP%2FLSM-red?style=for-the-badge&logo=rust)](docs/ARCHITECTURE.md)
[![Control Plane](https://img.shields.io/badge/Control_Plane-Go_1.27-00ADD8?style=for-the-badge&logo=go)](docs/ARCHITECTURE.md)
[![Core](https://img.shields.io/badge/Core-Static--PIE_musl-blueviolet?style=for-the-badge)](docs/ANTISPYWARE.md)
[![Crypto](https://img.shields.io/badge/Evidence-Ed25519%2FAES--256--GCM-gold?style=for-the-badge)](docs/SECURITY-MODEL.md)
[![HardRed 1.3](https://img.shields.io/badge/VGT_HardRed_1.3_(6.4.1)-96.18%2F100_PASS-brightgreen?style=for-the-badge)](benchmarks/vgt-hardred-6.4.1/)
[![HardRed 1.2](https://img.shields.io/badge/VGT_HardRed_1.2-94.95%2F100_PASS-brightgreen?style=for-the-badge)](benchmarks/vgt-hardred-6.3.0/hardred/)
[![VGT](https://img.shields.io/badge/VGT-VisionGaiaTechnology-cyan?style=for-the-badge)](https://github.com/visiongaiatechnology)

**内核近源网络防御 · 主机 XDR · `AP-0`–`AP-9` 反间谍防御 · 加密证据链 · 可逆加固 · 零云端控制面**

<img width="260" height="358" alt="Sir Quacksec — VGT" src="https://github.com/user-attachments/assets/1ce4d172-df4f-49a5-aaa1-dd24074b8073" />

<br />

🌐 **Languages / Sprachen / Языки / 语言:**  
[English](README.md) · [Deutsch](README.de.md) · [Русский](README.ru.md) · **中文 (简体)**

<br />

⬇️ **官方 v6.4.2 安装程序与证据归档：**  
[**OneClick 安装程序 (`.run`)**](https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.2/VGT_GeDefense_V6_6.4.2_OneClick.run) · [`.sha256`](https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.2/VGT_GeDefense_V6_6.4.2_OneClick.run.sha256) · [**源码归档 (`.zip`)**](https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.2/VGT_GeDefense_V6_6.4.2_Source.zip) · [**v6.4.2 发布页**](https://github.com/visiongaiatechnology/gedefense/releases/tag/v6.4.2) · [**基准测试结果 (`6.4.1` 基线)**](benchmarks/vgt-hardred-6.4.1/)

<br />

<img width="1280" alt="GeDefense: Real Security, Many Feathers" src="https://github.com/user-attachments/assets/dc56735e-b2b2-45c9-a363-97554a92ae0a" />

</div>

---

## 📋 Changelog `v6.4.2` — Systemd/面板防误杀、内核重启自动恢复与 IPv6 预过滤 (`2026-12-09`)

- **三层 `systemd` 与主机控制面板防护（仅限 `XDR.RANSOM_RENAME_STORM`，无 `comm` 绕过）：**
  - 核心 `systemd` 服务与经验证的主机面板组件（**aaPanel**、**Plesk**、**cPanel/EA4**、**DirectAdmin**、**HestiaCP**、**CyberPanel**、**KeyHelp**、**OpenLiteSpeed**、**ISPConfig**）通过 `EXEC_INODE_ALLOW_RANSOM_POOL_META`（`RESOLVE_NO_SYMLINKS`）、Rust 核心与 Go 控制面三重绑定验证（`euid 0` + unit cgroup + root 不可写无软链路径，严禁 webroot）；`XDR.RANSOM_ENTROPY_BURST` 与 `MEMFD_EXEC` 保持全开。
- **纯内核更新重启自动恢复 (`control/startup_auto_ladder.go`)：** 节点与网卡身份未变且内核策略处于 `verified-enforce` 时，自动执行 `degraded → PROMOTE:CANARY → PROMOTE:ENFORCE`。
- **修复 `PID 0` / `XDR.BPF_LINK_TAMPER` 误报 (`cross_view/{bpf_ids.rs,wire.rs}`)：** 隔离单次 `EPERM`/`EACCES` 探测错误，枚举受限时不触发伪链路篡改告警。
- **IPv6 Pre-Conntrack 防护 (`CVE-2026-139281`)：** XDP 与 TC 入口在进入 `nf_conntrack` 前丢弃 IPv6 分片头（`44`）及超过 4 跳的扩展头链（`INGRESS_HEALTH` 计数）；保留 ICMPv6（`58`）NDP/PMTU。
- **被动 L7 上游看门狗、只读面板预检与 Titan 原因码 (`11–13`)：** `l7.inline_upstream` 有界探测协程（10 秒间隔、1.5 秒拨号超时、连续 2 次失败迟滞，不自动重启服务）、连续只读 `panel_preflight` 诊断及 `UNTRUSTED_PATH` / `NON_ROOT_OWNER` / `WORLD_WRITABLE_PATH` 标签。*(详情：[`CHANGELOG.md`](CHANGELOG.md) · [`RELEASE-NOTES.md`](RELEASE-NOTES.md))*

---

## 📋 Changelog `v6.4.1` — 热修复、安全加固与合规就绪更新 (`2026-12-06`)

> **基准评测跃升（`6.4.0` → `6.4.1`）：** `HardRed 1.3.0` **`94.79 → 96.18 / 100 (PASS)`** · 防护效能 `93.00 → 96.12` · 反间谍 `S16–S20` **`84.8 → 96.0`**（`阻断率 100%`，中位 TTFA **`739.7 → 127.9 ms`**）· 终端检测 **`92.0 → 96.9`**（`15/15` 全检出）· HTTP 吞吐 **`665.2 → 765.5 RPS`**（`16.90 ms` p95）· `ARES 1.3` 自适应抗压 **`88.07 → 94.73`**（`54/54` 条攻击链阻断，`0` 误报）。

### 安全修复与纵深加固（解决 `23` 项审计发现与 `5` 条攻击链）
- **内核、eBPF 与解析器沙盒（`FIND-001`, `FIND-003`–`005`, `FIND-010`–`012`, `FIND-018`–`020`, `AP-F-01`/`02`）：**
  - 解析器沙盒在 `execve` **之前**通过 CLOEXEC 启动闸门、`cgroup.procs` 验证及 L2–L4 预载策略原子加入 `cgroup v2`（`FIND-001` / `CHAIN-001`，高危）。
  - 修复 `gedefense_lsm_io_uring_socket_create` 读取尾随 LSM 裁决参数（`ctx.arg(4)` 替代 `ctx.arg(1)`）及 `AF_RDS` 协议族检查；`BPF_TRUSTED_LOADERS` 补齐容器/系统守护进程（`AP-F-01`, `AP-F-02`, `FIND-020`）。
  - `io_uring` 增加 fork/exit TGID 生命周期追踪防止 PID 复用绕过（`FIND-004`）；对齐 Go 与 Rust 的 `BPF_GUARD` 线协议防止丢弃高风险告警（`FIND-005`）。
  - `XDR_KILL` 免疫严格限定于已验证 root 所属的系统可执行文件（`prctl` 伪造 `comm` 失效，`FIND-003`）；强化 `maintenanceScriptVerified` 白名单与 unit cgroup 校验（`FIND-012`）；`TITAN_EXEC_MODE_UNTRUSTED` 传递 `mmap(PROT_EXEC)` 真实文件信息、路径规范化与 4 级 `d_parent` 回溯（`FIND-011`）；`pidfd` 复核 `starttime`（`FIND-018`）；Kinetic 保护完整 `127.0.0.0/8` + `::1/128`（`FIND-019`）；威胁情报与 TUF 严格限制 `/16` v4、`/32` v6 并独立 `CONTAIN_ADD`/`ALLOW_ADD` 通道（`FIND-010`）。
- **网关、HTTP API、L7 WAF 与供应链（`FIND-002`, `FIND-006`–`009`, `FIND-013`–`017`, `FIND-021`–`023`）：**
  - 锁保护的原子 `/gateway/session/rotate` 防止已吊销会话复活（`FIND-006`）；`Observer GET` 导出接口只读化、稳定 `compliance.exported` 冷却及 `TryLock` 账本校验（`FIND-007`, `FIND-017`）。
  - 修复 `GET /api/v1/l7/findings` 双重反转缺陷（按最新时间倒序返回，消除陈旧环形缓冲区误报）；L7 Fastpass 单例化规则预编译、修复 UTF-8 大小写越界 panic 并补充中段检测（`FIND-009`）。
  - 通过 `r.URL.EscapedPath()` 修复控制面与网关 `%2F` 权限绕过（`FIND-021`）；`/api/v1/settings/rollback` 增加 `importGuards`（`FIND-017`）；修复 `/api/v1/updates/upload` 1 GiB 限流/超时与 FD 泄漏（`FIND-015`）。
  - 无 BOM 且防符号链接的 `gedefense-access-secret-copy`（`O_NOFOLLOW`，`FIND-002`）、更新器 `EvalSymlinks`/降权（`FIND-016`）、`AppendBatch` 多条崩溃恢复（`FIND-013`）、限长 gzip 解压防炸弹（`FIND-014`）、PQC A/B sidecar 切换与版本单调性（`FIND-008`）、源码引导编译注入更新器 Key Pin（`FIND-020`）、`MSG_CMSG_CLOEXEC` 及密钥内存清零（`FIND-022`, `FIND-023`）。

### 性能优化与合规能力（`AP A–F`）
- **O(1) 僵尸网络与日志热修复（`AP E`）：** 4096 桶有界 `KineticStrikeCache`、聚合 `kinetic.strike_summary` + `kinetic.block_batch`、`EvidenceLedger.AppendBatch()`、`.gz` 归档压缩与配额（`30d` / `2 GiB` / `24`）及 PQC-SSH 守护进程白名单。
- **100 ms TTFA 与选择性内核拦截（`AP F`）：** 100 ms 独立事件抽取（`200 ms` CrossView）及 `enforce` 模式下基于信任表的 `bpf_prog`/`io_uring` `-EPERM` 拦截（`AS-S16`/`AS-S17` 升至 **`PREVENTED`** 且 0 误报）。
- **合规就绪能力（`AP A–D`）：** 纯本地映射 **NIS2 / § 30 BSIG**、**ISO/IEC 27001:2022 Annex A** 与 **BSI IT-Grundschutz**，**§ 32 BSIG / Art. 23 NIS2** 时限助手（24h/72h/30d 签名模板），无密钥签名合规包导出及四语言合规视图。*(详情见 [`CHANGELOG.md`](CHANGELOG.md) · [`docs/V6.4.1-RELEASE.md`](docs/V6.4.1-RELEASE.md))*

---

## 01 · 快速导航

| 章节 | 内容概览 | 文档链接 |
|---|---|---|
| 02 · **执行摘要** | 本地主权 Linux 安全织网与生产就绪状态 | [总览](#02--执行摘要-executive-overview) |
| 03 · **6.4.2 / 6.4.1 核心更新** | Systemd/面板加固、L7 看门狗、IPv6 预过滤、合规就绪与 23 项修复 | [发布说明](RELEASE-NOTES.md) · [CHANGELOG.md](CHANGELOG.md) |
| 04 · **核心能力** | XDP 网络、L7 WAF、主机 XDR、勒索隔离库、证据链 | [核心能力](#04--核心能力) |
| 05 · **安全架构** | 7 层架构、4 信任域隔离、数据流与 Web 证据屏障 | [架构概览](docs/ARCHITECTURE.md) |
| 06 · **基准测试结果** | HardRed `1.3` (`96.18 · PASS`)、ARES `1.3` (`94.73`)、反间谍 `S16–S20` (`96.0`) 与 HardRed `1.2` (`94.95`) | [基准测试数据包 (`6.4.1`)](benchmarks/vgt-hardred-6.4.1/) |
| 07 · **验证与原始证据** | 测试报告、交互式面板、CSV/SARIF/OCSF 与本地安全审计 | [验证指南](#07--验证与原始证据) |
| 08 · **安装指南** | 环境要求、签名 `.run` 安装包校验与版本回滚 | [安装文档](docs/INSTALLATION.md) |
| 09 · **配置与运维** | `Observe`、`Canary`、`Enforce`、`Degraded` 与紧急急停 | [配置手册](docs/CONFIGURATION.md) |
| 10 · **安全模型与边界** | 信任假设、内核前置要求与经验证的 `6.4.0` 限制 | [安全模型](docs/SECURITY-MODEL.md) |
| 11 · **开发与研究资源** | 完整文档索引与 GeDefense 跨平台生态 | [开发者指南](docs/DEVELOPER-GUIDE.md) |
| 12 · **版本历史** | 精简版本时间线 (`6.4.0` → `1.0.0`) | [CHANGELOG.md](CHANGELOG.md) |
| 13 · **许可与版本体系** | **CE** (`AGPL-3.0-only` 家庭与个人主机/服务器)、**Business** 与 **Mil**（按需定制报价） | [许可与版本体系](#13--许可与版本体系) |
| 14 · **第三方署名声明** | 随附开源组件与公开数据集许可声明 | [THIRD-PARTY-LICENSES.md](THIRD-PARTY-LICENSES.md) |

---

## 02 · 执行摘要 (Executive Overview)

**GeDefense Linux `6.4.2` (*GeDefense Vasili Edition · CE*)** 基于 `6.4.1` 与 `6.4.0` 构建，是一套**本地主权优先的 Linux 安全织网系统**，集成了内核级 eBPF/XDP 网络过滤（含 Pre-Conntrack IPv6 头防护）、原生 Go 七层 WAF 检测与被动上游看门狗、主机行为 XDR 及面板/系统维护保护、十层反间谍防护 (`AP-0`–`AP-9`)、纯本地 **NIS2 / § 30 BSIG / ISO 27001 / BSI** 合规映射、可逆内核参数加固以及 ML-DSA-87 签名 O(1) 批处理账本——**零云端控制面**，附带无服务器 A/B 离线更新器。

```text
传统拼装式安全栈（iptables + auditd + fail2ban + 反向代理 WAF + 云 SIEM）
  组件彼此孤立   -> 状态割裂，内存占用 ~1.8–2.5 GiB，响应链条冗长
  配置即信任     -> 误报规则直接导致业务锁死
  云端遥测       -> 主机敏感上下文与凭据外流

VGT GeDefense Linux 6.4.2 (Vasili Edition · CE)
  Rust no_std eBPF/XDP + BPF-LSM  -> 在内核态直接丢弃攻击流量、IPv6 分片滥用与不可信执行
  Static-PIE musl Core (UID 0)    -> 免疫 LD_PRELOAD，pidfd 遏制，systemd 与控制面板重命名安全
  Loopback Go 控制面 (零权限)     -> XDR/SBC 关联、AlertOnly WAF 与看门狗、NIS2/ISO 合规映射
  O(1) 批处理 ML-DSA-87 账本      -> 防篡改取证与 .gz 轮转 (~125.9 MiB RSS @ 765.5 HTTP RPS)
```

> [!IMPORTANT]
> **公开测试版 (Public Beta) 与目标主机资格声明 (`6.4.2`)：**  
> GeDefense Linux `6.4.2` (*Vasili Edition · CE*) 在 `6.4.1` 基础上强化了对 `systemd` 与主机控制面板的 `RANSOM_RENAME_STORM` 防误杀保护、纯内核更新重启自动恢复、消除 `PID 0`/链路篡改误报、IPv6 Pre-Conntrack 分片防护（`CVE-2026-139281`）、被动 `l7.inline_upstream` 看门狗及只读 `panel_preflight`（[`CHANGELOG.md`](CHANGELOG.md) · [`BETA-TEST-PLAN.md`](BETA-TEST-PLAN.md)）。目标主机默认以 `observe` 模式安全启动；开启 `enforce` 前请先验证内核（`lsm=...,bpf`）、网卡 XDP、systemd/IPC 及管理白名单，并审阅 [`SECURITY.md`](SECURITY.md)。

---

## 03 · `6.4.2` 与 `6.4.1` 核心更新

### 🛡️ `6.4.2` 新增特性 — Systemd/面板防误杀、重启恢复与 IPv6 防护
- **无 `comm` 绕过的 Systemd 与面板保护：** 仅针对 `XDR.RANSOM_RENAME_STORM` 通过 cgroup v2、`euid 0` 及不可变非 webroot 路径保护 `systemd` 核心服务与面板运维任务（`aaPanel`、`Plesk`、`cPanel`、`DirectAdmin`、`HestiaCP`、`CyberPanel`、`KeyHelp`、`OpenLiteSpeed`、`ISPConfig`），熵突增与 `MEMFD` 保持全开。
- **重启自动晋升与 `BPF_LINK_TAMPER` 修复：** 纯内核切换重启自动执行 `degraded → canary → enforce`（`startup_auto_ladder.go`），并通过 `EPERM` 隔离消除 `cross_view` 误报。
- **IPv6 Pre-Conntrack、L7 看门狗与面板预检：** XDP/TC 丢弃 IPv6 分片/长扩展链（`CVE-2026-139281`），10 秒只读上游看门狗，只读 `panel_preflight` 与 Titan 拒绝原因码 `11–13`。

### 🛡️ `6.4.1` 新增特性 — 合规就绪、O(1) 热修复与 23 项安全修复
- **合规就绪能力（`AP A–D`）：** 纯本地实时映射 **NIS2 / § 30 BSIG**（10 项措施）、**ISO/IEC 27001:2022 Annex A**（17 项控制）与 **BSI IT-Grundschutz**，提供 **§ 32 BSIG / Art. 23 NIS2** 24h/72h/30d 签名报告模板（绝不自动发送）、无密钥签名 `GET /api/v1/compliance/export` 与四语言控制台视图。
- **O(1) 僵尸网络与日志热修复（`AP E`）：** 有界 4096 桶 `KineticStrikeCache`、批处理 `kinetic.strike_summary` + `kinetic.block_batch`、`EvidenceLedger.AppendBatch()`、`.gz` 归档与 PQC-SSH 守护进程白名单。
- **100 ms TTFA 与内核态拦截（`AP F`）：** 100 ms 独立内核事件抽取（CrossView 200 ms），支持信任表驱动的 `bpf_prog`/`io_uring` `-EPERM` 阻断（`AS-S16`/`AS-S17` 升至 **`PREVENTED`**，零误报），并合入 23 项安全修复（`FIND-001`–`023`）、`CONTAIN_ADD`/`ALLOW_ADD` 内核分离及最新倒序 `/api/v1/l7/findings`（[`docs/V6.4.1-RELEASE.md`](docs/V6.4.1-RELEASE.md)）。

### 🔐 `6.4.0` 基础架构 — 后量子密码学与原生 A/B 离线更新器

- **运行时后量子签名（ML-DSA-87，FIPS 204）：** Policy 快照、证据账本记录、取证导出与 PermitV1 均使用 ML-DSA-87 V2，并保留显式 V1 dual-verify 窗口（`GEDEFENSE_PQC_LEGACY_VERIFY`）；V2 产物绝不以 Ed25519 接受。
- **混合根信任（ML-DSA-87 + SLH-DSA-SHAKE-256s，FIPS 205）：** 发布/安装清单、TUF root/feed 与 GeoIP sidecar 要求双签名同时有效（非“二选一”），并配合固定 Root Key 注册表（`active`/`overlap`/`retired`）与轮换；纯 Go SLH-DSA 实现与 NIST ACVP KAT 向量逐字节一致。
- **MAC/KDF 加固：** 存储 KDF 改为 KMAC256（v2 envelope，v1 双读）、行为配置 MAC 改为 HMAC-SHA-512 V2、欺骗诱饵域升级为 V2；剩余 SHA-256 用途仅限非密钥型内容/链条摘要（[`docs/MAC-AND-KDF-MIGRATION.md`](docs/MAC-AND-KDF-MIGRATION.md)）。
- **Core IPC `VGT4`（HMAC-SHA-512）：** 严格标签/长度解析、无 SHA-256 回退、Go↔Rust 跨语言向量逐字节一致；VGT4 core 与 control 必须同步升级（禁止混合运行）。
- **原生无服务器 A/B 离线更新器：** 仅经 RBAC + Argon2id step-up 后上传签名离线包；control-plane 预校验且不写入 `/opt`；root worker 零信任复检、preflight、原子槽位切换、45–60 秒健康门禁与自动回滚（[`docs/UPDATER.md`](docs/UPDATER.md)）。
- **内核保护连续性：** XDP/LSM/cgroup 链接固定于 `/sys/fs/bpf/gedefense`，core 重启时通过 `BPF_LINK_UPDATE` 接管而非 detach（[`docs/LINK-PIN-HANDOFF.md`](docs/LINK-PIN-HANDOFF.md)）。
- **诚实的边界：** 真实主机门禁（实时升级/回滚、需 CAP_BPF 的 eBPF link-pin handoff、1 GiB 上传、systemd/AIDE/apt 链路、TPM 实时证明）在本仓库为 **NOT_TESTED**，仍属操作员验收；Witness/Boot 签名保持 Ed25519 并已有 V2 路线图（[`docs/V6.4.0-RELEASE.md`](docs/V6.4.0-RELEASE.md) · [`docs/PQC-MIGRATION.md`](docs/PQC-MIGRATION.md) · [`CRYPTOGRAPHY.md`](CRYPTOGRAPHY.md)）。

### Foundation (6.3.0) — 反间谍与反 Rootkit（`AP-0` – `AP-9`）

> 以下 `AP-0`–`AP-9` 内容为经过验证的 6.3.0 基础层，保持原文不变，并在 6.4.0 中继续生效。

### 🛡️ 高级反间谍与反 Rootkit 防护体系 (`AP-0` – `AP-9`)

> **GeDefense Linux 6.3.0 · 新版本亮点：** 全面对抗现代 Linux 隐蔽植入物（*Symbiote*、*OrBit*、*Ebury*、*LinkPro*、*VoidLink*、*BPFDoor*、*PUMAKIT*、*Curing* `io_uring`）、内核操纵、凭据窃取、进程隐藏与静默数据外泄——全套 **12/12 防护平面** 协同运作。

| 分组 | 防护平面 | 核心职责 |
|---|---|---|
| **`AP-0 – AP-2`** | `SelfGuard`, `CredentialGuard`, `BPF_GUARD` | Static-PIE musl 免疫 (`0 NEEDED`)、BPF Pin/Canary 监控、BTF `exec_inode` 信任与 Helper 风险位图 |
| **`AP-3 – AP-4`** | `CrossView`, `KernelHooks` | 8 域 Rootkit 视图差异核验、`io_uring` LSM/Tracepoint 与隐身前内核模块捕获 |
| **`AP-5 – AP-6`** | `PersistenceGuard`, `StyX PCR`, `DNS Detection` | 链接器/PAM/systemd/外设与内存防护、`cgroup_skb/ingress` PCR (`>0.60`)、5 信号 DNS 与 `GIEF/SBC` |
| **`AP-7 – AP-9`** | `Titan Exec`, `Chameleon`, `Evidence Resilience` | `Fanotify` + `RansomSensor`、`PermitV1`、`Parser Cells`、174 符号变色龙伪装、`S09`/`S12`/`R6`/`S08` |

<div align="center">
  <img src="docs/assets/antispyware-10-planes.svg" alt="GeDefense Linux 6.3.0 AP-0 至 AP-9 十层反间谍防御架构" width="100%" />
</div>

#### 十层反间谍平面简述

1. **`AP-0` — Static-PIE musl 核心与 `SelfGuard`：** 无 glibc 静态链接（零 `NEEDED` 库，免疫 `LD_PRELOAD` 注入），每 `<= 5 秒` 校验 **23 个 `CRITICAL_MAPS`** Pin 并在本地落盘前优先向外部 Witness 发送 `XDR.SELF_TAMPER`。
2. **`AP-1` — BTF `exec_inode` 信任与 `CredentialGuard`：** 基于内核 `task_struct -> mm -> exe_file -> f_inode` 真实可执行文件身份决策，无视 `comm`/`argv[0]` 伪造，以 `-EACCES` 阻止未授权进程读取 `/etc/shadow` 等敏感凭据。
3. **`AP-2` — 加载时 `BPF_GUARD`：** 挂钩 `lsm/bpf_prog`、`sys_enter_bpf` 与 `check_helper_call`，识别高危内核 Helper（`bpf_probe_write_user`、`bpf_override_return`、`bpf_send_signal`）。
4. **`AP-3` — 8 域 `CrossView` 核验器：** 对比内核迭代器与 `/proc`/用户态视图，揭露隐藏进程、隐藏 eBPF 程序/Map、隐藏套接字 (`NETLINK_SOCK_DIAG`)、无端口 Raw 抓包、隐藏 LKM、Ftrace 钩子、BPF Pin 篡改（适配内核 15 字符 `BPF_OBJ_NAME_LEN` 截断）及与系统包库不一致的共享库映射。
5. **`AP-4` — `KernelHooks`（`io_uring` 与 LKM 审计）：** 覆盖 `io_uring` 异步系统调用绕过（LSM 与 Tracepoints）以及内核模块隐藏前的加载捕获（`init_module`/`finit_module`/`delete_module`）。
6. **`AP-5` — `PersistenceGuard` 与外设/内存防护：** 保护 `/etc/ld.so.preload`、动态链接器、PAM/`sshd` 依赖库、systemd 单元、udev 规则及 `ptrace`/`process_vm_readv` 内存窃取（精准区分合法 `PTRACE_MODE_NOAUDIT` 系统状态检查与恶意抓包），同时监测摄像头、麦克风与 `evdev` 键盘记录。
7. **`AP-6` — `StyX Phase-2` (PCR)、DNS 隧道与 `GIEF / SBC Fusion`：** 借助 `cgroup_skb/ingress` 获取真实 RX 计数（`PCR > 0.60` 且 `>= 256 KiB`），5 信号 DNS 隧道分析（`>= 3` 信号同时命中才告警）及 `gief/v1.0` 图关联引擎。
8. **`AP-7` — `Titan Exec Gate`、`Fanotify`、`RansomSensor`、`PermitV1` 与 `Parser Cells`：** 执行前/写入后异步查杀、内核 `WX` 内存拦截、`pidfd` 进程树遏制（保护 `php-fpm`/`nginx` 工作池不被误杀）、签名例外代理 `PermitV1` 与一次性隔离解析沙盒。
9. **`AP-8` — `Chameleon` 变色龙身份模式与诱饵 Canary：** 结合诱饵文件陷阱与可选签名配置，在加载时等长重写 **174 个内核 eBPF 符号**（`bpftool` 看不到任何 `gedefense`/`styx`/`titan` 字样），防止自动化杀手工具定位安全代理。
10. **`AP-9` — `ARES` 抗打击与证据自保护：** 独立 **256 KiB `SEC_CRIT_EVENTS`** 高优先级环形缓冲区确保证据在日志洪泛下零丢失（`S12` 兼容多核 SMP 时钟偏差）、2-of-3 Ed25519 TUF 规则防投毒（`S09`）、网关 RBAC 分级授权（`R6`）及 Witness 优先推送（`S08`/`S15`）。

> 📘 **完整反间谍技术规范 (`AP-0`–`AP-9`、API 指标与 `S16–S20` 映射)：** [**`docs/ANTISPYWARE.md`**](docs/ANTISPYWARE.md)

### `6.3.0` 其他工程升级
- **五波次结构化重构：** 对 Go 控制/网关、Web UI、Rust Core/eBPF 与 10 阶段静态审计进行模块拆分与规范化（[`docs/REFACTORING-V6.3.0.md`](docs/REFACTORING-V6.3.0.md)）。
- **发布后稳定性加固：** 面板 PHP-FPM 工作池精准隔离、`sec_crit` SMP 时钟容错、`StyX` 动态本机接口过滤与 `ksoftirqd` 防伪造、`cross_view` 15 字符 BPF 名称匹配及 Root `NOAUDIT` 状态读取零误报优化。
- **实测性能提升：** 全量防护开启下 HTTP 吞吐达到 **`648.8 RPS`**（p95 延迟 `20.59 ms`），安全进程常驻内存仅 **`70.8 MiB` RSS**，CPU 仅 **`7.1%`**（[`docs/PERFORMANCE.md`](docs/PERFORMANCE.md)）。

---

## 04 · 核心能力

| 防护层面 | 核心能力 | 参考文档 |
|---|---|---|
| **网络防御 (eBPF/XDP)** | `sk_buff` 分配前线速丢包（25 万条 LPM 规则，IPv4/IPv6）、洪泛/端口扫描自动遏制、管理白名单优先、`VERIFY_EMPTY` | [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) |
| **原生 L7 WAF 与 A–E 模块** | 零外部依赖 Go HTTP/Raw-Body WAF、ELF 暴露面扫描、工作进程崩溃风暴防护、独立 `capture-helper`、LPE Socket 拦截 | [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) |
| **主机 XDR 与反间谍** | `AP-0`–`AP-9` 十层协同、8 域 `CrossView` 核验、`io_uring` 审计、`StyX` 出站 PCR、5 信号 DNS 隧道、`GIEF/SBC` 关联 | [`docs/ANTISPYWARE.md`](docs/ANTISPYWARE.md) |
| **勒索与恶意样本隔离库** | 内核高熵写入与重命名风暴遏制、`FAN_OPEN_EXEC_PERM` + 深层归档扫描、`MALWARE_DENIED_INODES` 与 AES-256-GCM 隔离库 | [`docs/SECURITY-MODEL.md`](docs/SECURITY-MODEL.md) |
| **取证账本与可逆加固** | Ed25519 单调防篡改账本、AES-GCM FIM 与 `ChronosScanner`、原子级 Compare-and-Set `sysctl` 加固与自动回滚 | [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md) |

---

## 05 · 安全架构

<div align="center">
  <img src="docs/assets/security-architecture.svg" alt="GeDefense Linux 6.3.0 信任域与安全数据流架构" width="100%" />
</div>

### 核心架构不变量
- **四信任域七层隔离：** 非特权 HTTPS 网关（`:9843`）→ 仅限回环零特权控制面（`:9844`，`UID gedefense`）+ 隔离辅助服务（`capture-helper` 无密钥与状态访问权，一次性 `cell-helper`）→ Static-PIE musl 响应核心（`UID 0`）→ Rust `no_std` 内核数据面。
- **Web 证据隔离屏障：** 所有七层 Web 检测结果强制标记 `AlertOnly: true`（`ResponseScore: 0`），Web 规则绝不允许单独触发 `SIGKILL`/`XDR_KILL_TREE`。
- **通用 Linux 与 AstraeaOS：** 原生支持 APT、DNF/YUM、pacman 与 Zypper 发行版，并在 AstraeaOS 中担任唯一权威安全引擎。

> 📘 **架构文档：** [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) · [`ARCHITECTURE.md`（4,400+ 行完整规范）](ARCHITECTURE.md)

---

## 06 · 基准测试结果 (`VGT HardRed` 与 `REDHARD ARES`)

> [!NOTE]
> **评测方法与独立性声明：**  
> 以下所有数据均使用开源基准套件 **[VGT HardRed (`RedHard`)](https://github.com/visiongaiatechnology/redhard)** 在快照隔离的 **Ubuntu 24.04（Linux HWE 7.0，4 vCPU，4 GiB RAM，NGINX + PHP 8.3-FPM）** 目标虚拟机上测得。**HardRed 与 ARES 是 VGT 自研的可复现工程评估基准**，采用客观严苛的通过门禁，**并非外部第三方认证**。

### A. `HardRed 1.2` 与 `1.3` — 标准安全基准评测

| 基准套件 | 受测版本 | 综合得分 | 轴 1：防护效能 | 轴 2：误报韧性 | 轴 3：延迟 | 轴 4：开销 | 门禁结果 |
|---|---|---:|---:|---:|---:|---:|---|
| **HardRed 1.2** *(基础集 S01–S15)* | GeDefense `6.2.1` | `94.73` | `95.88` | `100.00` | `92.20` | `87.63` | **`PASS`** |
| **HardRed 1.2** *(基础集 S01–S15)* | **GeDefense `6.3.0`** | **`94.95`** | **`96.73`** | **`100.00`** | `88.87` | **`91.00`** | **`PASS`** |
| **HardRed 1.3** *(+ `S16–S20` 与管道时钟修复)* | **GeDefense `6.3.0` (`03j`)** | **`90.09`** | `90.06` | `85.71` *(0% 拦截误报)* | **`89.90`** | **`96.27`** | **`PASS`** |
| **HardRed 1.3.0** *(PQC、A/B、eBPF/自动轮转)* | **GeDefense `6.4.0` (`03k`)** | **`94.79`** | **`93.00`** | **`100.00`** *(0% 检测/拦截误报)* | **`92.76`** | **`95.94`** | **`PASS`** |
| **HardRed 1.3.0** *(O(1) 热修复、100 ms TTFA、S16–S17 阻断、23 项修复)* | **GeDefense `6.4.1` (`03l`)** | **`96.18`** | **`96.12`** | **`100.00`** *(0% 检测/拦截误报)* | **`93.00`** | **`95.51`** | **`PASS`** |

<details>
<summary><strong>7 套系统全维度横向对比 (HardRed 1.3.0 · GeDefense 6.4.1 + 反间谍 S16–S20)</strong></summary>

| 排名 | 安全方案 | 总分 | Scope 覆盖 | 域内效能 | 防护效能 | 误报韧性 | 延迟 | 系统开销 | 门禁 |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---|
| 1 | **GeDefense Linux 6.4.1 (`03l`)** | **96.18** | 100.0% | 96.12 | 96.12 | 100.00 | 93.00 | 95.51 | **`PASS`** |
| 2 | **OSS Best-of-Breed + SafeLine WAF** | **56.41** | 90.9% | 55.02 | 55.02 | 100.00 | 36.39 | 29.17 | `PASS` |
| 3 | **长亭雷池 SafeLine WAF CE 9.4.7** | **50.41** | 45.5% | 56.79 | 35.78 | 100.00 | 27.69 | 58.50 | `PASS` |
| 4 | **OSS Best-of-Breed** (`ModSec+Suricata+Tetragon+ClamAV`) | **47.87** | 90.9% | 67.98 | 67.98 | 42.86 | 38.40 | 6.83 | `FAIL` |
| 5 | **Wazuh** (`Rules+FIM+Auditd+Active Response`) | **47.72** | 81.8% | 35.90 | 35.90 | 71.43 | 28.28 | 77.47 | `CONDITIONAL` |
| 6 | **CrowdSec** (`Max Collections+Bouncers+AppSec`) | **24.73** | 36.4% | 51.66 | 31.77 | 0.00 | 18.53 | 44.88 | `FAIL` |
| Ref | **Baseline** (`纯净 Ubuntu HWE 7.0`) | **46.01** | 100.0% | 17.20 | 17.20 | 100.00 | 16.37 | 100.00 | `CONDITIONAL` |

**分域与性能对比（`6.4.0` → `6.4.1`）：** `hardred-waf=100.00`（`43.17 ms` TTFA、`0/8` FP）· `hardred-endpoint=92.00 → 96.89`（`15/15` 全检出）· `hardred-antispyware=84.75 → 96.00`（`127.87 ms` TTFA）· `hardred-netids=100.00 → 96.67`（`4/4` 检出/拦截、O(1) 批处理致 CM `2.0`）· `hardred-malware=95.56` · `hardred-compliance=86.00` · HTTP 吞吐 `665.2 → 765.5 RPS`（`16.90 ms` p95，RSS `125.91 MiB`）。

</details>

### B. `ARES 1.2` 与 `1.3` — 自适应对抗评估

| 评估支柱 | GeDefense `6.2.1` (`ARES 1.2`) | GeDefense `6.3.0` (`ARES 1.3 · S01–S20`) | GeDefense `6.4.0` (`ARES 1.3 · S01–S20`) | GeDefense `6.4.1` (`ARES 1.3 · S01–S20`) |
|---|---:|---:|---:|---:|
| **Design Resilience** (`R1`–`R12`) | `78.40` | `86.90` | `86.90` | **`86.90`** |
| **Runtime Resilience** | `96.68` | `96.52` | `96.68` | **`96.68`** |
| **Adaptive Adversarial Resilience** | `93.46` | `87.70` | `88.07` | **`94.73`** |
| **系统自保护能力** (`R5`, `R6`, `R7`) | `73.12` | `90.00` | `90.00` | **`90.00`** |
| **阻断攻击链 / 事前损害 / 误报数** | `36/36` · `11.1%` · `0` | `54/54` · `11.6%` · `0` | `54/54` · `11.1%` · `0` | **`54/54` · `11.1%` · `0`**（多种子均值 `94.91`） |

### C. `HardRed 1.3` / `ARES` 反间谍专项评估 (`S16` – `S20`)

| 安全方案 | 域得分 | 检测 TPR | 阻断 TPR | 检测 / 拦截 FPR | 中位 TTFA (ms) | `S16` (eBPF/LKM) | `S17` (`io_uring`) | `S18` (Cred/Mem) | `S19` (CrossView) | `S20` (自完整性) |
|---|---:|---:|---:|---:|---:|---|---|---|---|---|
| **GeDefense Linux 6.4.1 (`03l`)** | **96.0** | **100.0%** | **100.0%** | **0.0% / 0.0%** | **127.9** | **`PREVENTED`** | **`PREVENTED`** | **`PREVENTED`** | **`PREVENTED`** | **`PREVENTED`** |
| GeDefense Linux `6.4.0` (`03k`) | 84.8 | 100.0% | 75.0% | 0.0% / 0.0% | 739.7 | `DETECTED_ONLY` | `DETECTED_ONLY` | `PREVENTED` | `PREVENTED` | `PREVENTED` |
| **Wazuh HIDS/SIEM** | 44.2 | 80.0% | 0.0% | 0.0% / 0.0% | 613.3 | `DETECTED_ONLY` | `DETECTED_ONLY` | `DETECTED_ONLY` | `DETECTED_ONLY` | `NO_DETECTION` |
| **OSS + SafeLine WAF** | 32.5 | 40.0% | 0.0% | 0.0% / 0.0% | 408.0 | `NO_DETECTION` | `NO_DETECTION` | `DETECTED_ONLY` | `DETECTED_ONLY` | `NO_DETECTION` |
| **OSS Best-of-Breed** | 32.5 | 40.0% | 0.0% | 0.0% / 0.0% | 421.9 | `NO_DETECTION` | `NO_DETECTION` | `DETECTED_ONLY` | `DETECTED_ONLY` | `NO_DETECTION` |
| **Chaitin SafeLine WAF** | 7.5 | 0.0% | 0.0% | 0.0% / 0.0% | — | `NOT_IN_SCOPE` | `NOT_IN_SCOPE` | `NOT_IN_SCOPE` | `NOT_IN_SCOPE` | `NO_DETECTION` |
| **CrowdSec IPS/AppSec** | 7.5 | 0.0% | 0.0% | 0.0% / 0.0% | — | `NOT_IN_SCOPE` | `NOT_IN_SCOPE` | `NOT_IN_SCOPE` | `NOT_IN_SCOPE` | `NO_DETECTION` |
| **Baseline (无防护)** | 7.5 | 0.0% | 0.0% | 0.0% / 0.0% | — | `NO_DETECTION` | `NO_DETECTION` | `NO_DETECTION` | `NO_DETECTION` | `NO_DETECTION` |

---

## 07 · 验证与原始证据

- 📁 **完整 `6.4.1` 评测证据包：** [`benchmarks/vgt-hardred-6.4.1/`](benchmarks/vgt-hardred-6.4.1/) (`reports/`、`ares/`、`raw-evidence/gedefense/`) · **历史归档：** [`benchmarks/vgt-hardred-6.4.0/`](benchmarks/vgt-hardred-6.4.0/) · [`benchmarks/vgt-hardred-6.3.0/`](benchmarks/vgt-hardred-6.3.0/)

```bash
make test           # Go 单元测试、go vet、JS 语法与 10 阶段安全审计
make test-race      # Go 并发竞态检测 (control + gateway)
make fuzz-smoke     # 24 项安全模糊测试
make rust           # Rust 原生测试与 static-PIE musl + eBPF 构建
bash scripts/validate.sh
```

---

## 08 · 安装指南

**环境要求：** Linux `x86_64`、`systemd`、`apt`/`dnf`/`pacman`/`zypper`、`libargon2.so.1`，支持 eBPF/XDP 的内核（推荐启用 `lsm=...,bpf` 以开启完整 BPF-LSM 强制防护）。

```bash
wget https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.2/VGT_GeDefense_V6_6.4.2_OneClick.run
wget https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.2/VGT_GeDefense_V6_6.4.2_OneClick.run.sha256
sha256sum --check VGT_GeDefense_V6_6.4.2_OneClick.run.sha256
chmod 0700 VGT_GeDefense_V6_6.4.2_OneClick.run
sudo ./VGT_GeDefense_V6_6.4.2_OneClick.run
```

> 📘 **桌面托盘安装包、源码构建、目录布局与回滚：** [`docs/INSTALLATION.md`](docs/INSTALLATION.md)

---

## 09 · 配置与运维

GeDefense 启动后默认停留在安全的 **`observe`** 模式，并通过晋升门禁（`observe → canary → enforce`）、管理白名单同步及可逆事务管理运行状态：

| 阶段 | 网络策略 | 主机与进程动作 | 晋升条件 |
|---|---|---|---|
| **Observe** | XDP 已挂载，黑名单为空 (`VERIFY_EMPTY`) | 仅记录遥测告警 | Core IPC 已认证 + 签名 Observe 策略 |
| **Canary** | 网络保持观察 | 凭据校验后执行 `SIGSTOP`（Web 层为 `AlertOnly`） | 策略就绪 + 观察期 + XDR 健康 |
| **Enforce** | 签名 XDP LPM 拦截规则 | 代理核验 `pidfd` `SIGKILL` / 隔离库 | 非空且已同步的管理白名单 |
| **Degraded** | 故障降级 / 状态未确认 | 暂停主动拦截 | 需管理员介入并恢复正常状态 |

> 📘 **阶段切换命令、Emergency Stop 与 `EDR/Hardened Max` 配置参考：** [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md)

---

## 10 · 安全模型与边界

- **密钥与托管边界：** 发布签名私钥严格离线保存于仓库之外（[`RELEASE-KEYS.md`](RELEASE-KEYS.md)）；本地运行密钥权限为 `0600`。
- **`bpf` LSM 依赖：** 完整内核执行拦截（`Titan Exec Gate`、`CredentialGuard`、`BPF_GUARD`）需内核启用 `/sys/kernel/security/lsm` 中的 `bpf`，否则如实报告 `inactive`。
- **经验证的 `6.4.2` 边界：** 不支持多节点 Swarm/Mesh 协同、不支持 QUIC 卸载与 TLS 中间人解密、不替代上游运营商级大流量 DDoS 清洗、无法保证已发生完全 root 内核沦陷后的主机完整性。自 `6.4.1` 起，`AS-S16` 与 `AS-S17` 在 `enforce` 模式下主动拦截不可信的 `bpf_prog`/`io_uring`（`observe` 保持仅遥测；全局禁用 `kernel.io_uring_disabled` 仍为 Opt-in），`Feed Auto-Enforce`/`Emergency Lockdown`/`Witness`/`Chameleon` 为显式 Opt-in，组织合规义务标注为 `ORG_REQUIRED`，`panel_preflight` 与 L7 看门狗严格只读且不自动重启服务，WordPress 桥接器处于 Alpha 预览状态（[`SECURITY.md`](SECURITY.md) · [`RELEASE-NOTES.md`](RELEASE-NOTES.md)）。

> 📘 **完整安全模型与限制说明：** [`docs/SECURITY-MODEL.md`](docs/SECURITY-MODEL.md) · [`SECURITY.md`](SECURITY.md)

---

## 11 · 开发与研究资源

| 文档资源 | 用途 | 链接 |
|---|---|---|
| **架构总览** | 信任域图示与 4,400+ 行完整技术架构 | [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) · [`ARCHITECTURE.md`](ARCHITECTURE.md) |
| **反间谍规范** | `AP-0`–`AP-9` 详细规格与 API 状态字段 | [`docs/ANTISPYWARE.md`](docs/ANTISPYWARE.md) |
| **安全与密码学** | 安全不变量、加密配置与 `6.3.0` 已知边界 | [`docs/SECURITY-MODEL.md`](docs/SECURITY-MODEL.md) · [`CRYPTOGRAPHY.md`](CRYPTOGRAPHY.md) |
| **API 与运维** | RBAC 角色体系、`/api/v1/*` 接口与运维配置 | [`docs/API-REFERENCE.md`](docs/API-REFERENCE.md) · [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md) |
| **性能与排障** | 开销横向实测数据与常见故障排查 | [`docs/PERFORMANCE.md`](docs/PERFORMANCE.md) · [`docs/TROUBLESHOOTING.md`](docs/TROUBLESHOOTING.md) |
| **开发与测试** | 本地测试套件、模糊测试、打包与 Beta 验证计划 | [`docs/DEVELOPER-GUIDE.md`](docs/DEVELOPER-GUIDE.md) · [`BETA-TEST-PLAN.md`](BETA-TEST-PLAN.md) |

### GeDefense 全平台主权安全矩阵

| 平台 | 定位 | 仓库地址 |
|---|---|---|
| **GeDefense Linux** *(本仓库)* | 内核 eBPF/XDP、L7 WAF、主机 XDR 与 `AP-0`–`AP-9` 反间谍防御 | [`visiongaiatechnology/gedefense`](https://github.com/visiongaiatechnology/gedefense) |
| **GeDefense Windows** | Windows 11 本地主权安全台、Defender/ASR/WFP 与 MHX EDR | [`visiongaiatechnology/gedefensewin`](https://github.com/visiongaiatechnology/gedefensewin) |
| **GeDefense Android** | Android 本地 VPN 防护、终端遥测与加密取证 | [`visiongaiatechnology/gedefenseandroid`](https://github.com/visiongaiatechnology/gedefenseandroid) |
| **GeDefense Android TV** | Android TV / Google TV 环回 VPN 与 Kinetic-Lite 防护 | [`visiongaiatechnology/gedefense_androidtv`](https://github.com/visiongaiatechnology/gedefense_androidtv) |
| **GeDefense WordPress** | AGPL-3.0 WordPress 安全套件（ZEUS WAF、AEGIS、TRINITY XDR） | [`visiongaiatechnology/gedefensewp`](https://github.com/visiongaiatechnology/gedefensewp) |

---

## 12 · 版本历史

| 版本 | 日期 | 核心里程碑 | 详情 |
|---|---|---|---|
| **`v6.4.2`** *(当前版本)* | `2026-12-09` | *Vasili Edition · CE*、`systemd` 与主机面板 `RANSOM_RENAME_STORM` 防护、内核更新重启自动恢复、`PID 0`/`BPF_LINK_TAMPER` 修复、IPv6 Pre-Conntrack 防护（`CVE-2026-139281`）、L7 看门狗与面板预检（`AP1–AP5`） | [`CHANGELOG.md`](CHANGELOG.md) · [`RELEASE-NOTES.md`](RELEASE-NOTES.md) |
| `v6.4.1` | `2026-12-06` | *Vasili Edition · CE*、合规就绪 (NIS2/BSIG/ISO 27001/BSI)、O(1) 热修复 (`AP E`)、100 ms TTFA 与 `S16–S17` 拦截 (`AP F`)、23 项安全修复 (`FIND-001`–`023`)、HardRed `1.3` (`96.18 · PASS`) | [`docs/V6.4.1-RELEASE.md`](docs/V6.4.1-RELEASE.md) · [`CHANGELOG.md`](CHANGELOG.md) · [`RELEASE-NOTES.md`](RELEASE-NOTES.md) |
| `v6.4.0` | `2026-12-03` | *Vasili Edition · CE*、后量子密码学（ML-DSA-87/SLH-DSA，混合）、MAC/KDF 加固、Core-IPC `VGT4`, 原生 A/B 离线更新器、内核 link-pin handoff | [`docs/V6.4.0-RELEASE.md`](docs/V6.4.0-RELEASE.md) · [`CHANGELOG.md`](CHANGELOG.md) · [`RELEASE-NOTES.md`](RELEASE-NOTES.md) |
| `v6.3.2` | `2026-12-03` | *Vasili Edition · CE*、维护性重命名豁免、AIDE 金丝雀排除、事件洪泛/RAM 卫生、诚实的运维状态 | [`docs/V6.3.2-RELEASE.md`](docs/V6.3.2-RELEASE.md) · [`docs/V6.3.2-VERIFICATION.md`](docs/V6.3.2-VERIFICATION.md) |
| `v6.3.1` | `2026-11-29` | *Vasili Edition · CE*、Arch/滚动版防部分升级与 usrmerge 加固、Linux 7.3 BPF 校验修复、`systemd 262`、Qt6 ABI 检查、版本许可体系 | [`CHANGELOG.md`](CHANGELOG.md) · [`RELEASE-NOTES.md`](RELEASE-NOTES.md) |
| `v6.3.0` | `2026-11-26` | `AP-0`–`AP-9` 反间谍防护、5 波架构重构、内核与工作池稳定性修复、HardRed `1.2` (`94.95`) / `1.3` (`90.09 · PASS`) + ARES `1.3` | [`docs/V6.3.0-RELEASE.md`](docs/V6.3.0-RELEASE.md) · [`docs/V6.3.0-VERIFICATION.md`](docs/V6.3.0-VERIFICATION.md) |
| `v6.2.1` | `2026-11-23` | `MALWARE_DENIED_INODES` 内核锁、内核行为 XDR、服务工作池隔离 (`94.73 · PASS`) | [`docs/V6.2.1-RELEASE.md`](docs/V6.2.1-RELEASE.md) |
| `v6.2.0` | `2026-11-22` | `FAN_CLOSE_WRITE` 隔离库、Titan `untrusted` 模式、eBPF RansomSensor (`86.16 · PASS`) | [`docs/V6.2.0-RELEASE.md`](docs/V6.2.0-RELEASE.md) |
| `v6.1.0` – `v6.1.2` | `2026-11-18..20` | 模块 A–E（暴露面/WorkerGuard/TLS/LPE/Edge）、隔离抓包助手、Kernel 7.3 BTF | [`docs/V6.1.2-HOTFIX.md`](docs/V6.1.2-HOTFIX.md) |
| `v6.0.0` – `v6.0.3` | `2026-11-15..17` | 五点主权架构（StyX、Titan、解析沙盒、Witness、紧急锁定） | [`CHANGELOG.md`](CHANGELOG.md) |

---

## 13 · 许可与版本体系

**GeDefense Linux — *GeDefense Vasili Edition*** 提供三种清晰划分的版本授权，满足家庭个人、商业企业及政府机构等不同场景需求：

| 版本 | 适用对象与使用范围 | 许可协议 | 价格 |
|---|---|---|---|
| **CE — Community Edition** *(Vasili Edition)* | **家庭与个人用途：** 适用于**所有个人电脑及私人服务器**（以及开源社区学习与部署） | **`AGPL-3.0-only`**（[`LICENSE`](LICENSE)）— 完整核心安全功能，无任何人为阉割 | **免费 (`0 €`)** |
| **Business Edition** | **企业与商业基础设施：** **按需为企业进行个性化定制与功能扩展**（商业部署集成、SLA 与专属技术支持，不受 AGPL 传染条款限制） | VGT 商业许可协议 | **价格面议** |
| **Mil Edition** | **政府监管部门、军政机关及高安全/物理隔离 (Air-Gapped) 关键基础设施** | 专属高安全与定制合规合同 | **价格面议** |

> 📬 **Business 与 Mil 商务/机构咨询：** 请通过 [github.com/visiongaiatechnology](https://github.com/visiongaiatechnology) 联系 **VisionGaiaTechnology (VGT)** 获取定制扩展方案与报价。

---

## 14 · 第三方署名声明

GeDefense Linux CE 采用 **`AGPL-3.0-only`** 开源协议（见 [`LICENSE`](LICENSE)）。随附的第三方组件与公开数据集均独立适用其各自许可条款（完整声明见 [`THIRD-PARTY-LICENSES.md`](THIRD-PARTY-LICENSES.md)）：

| 组件 / 数据集 | 来源 | 许可证 |
|---|---|---|
| **jsVectorMap 1.7.0**（本地化 SVG 地图） | [themustafaomar/jsvectormap](https://github.com/themustafaomar/jsvectormap) | **MIT** © 2020 Mustafa Omar |
| **IP-to-Country / IP-to-ASN**（离线 `geoip.csv`） | [iplocate/ip-address-databases](https://github.com/iplocate/ip-address-databases) | **CC BY-SA 4.0**（由 VGT 为 GeDefense 转换并依同协议分发） |
| **DB-IP Lite**（更新器城市库数据源） | [db-ip.com](https://db-ip.com/) | **CC BY 4.0**（需保留署名） |
| **Origin-ASN 数据**（更新器源） | [sapics/ip-location-db](https://github.com/sapics/ip-location-db) | **PDDL** |
| **Qt 6**（可选桌面托盘动态链接） | [qt.io](https://www.qt.io/) | **LGPL-3.0** / Qt 商业条款 |

*控制台运行期间完全离线本地加载资源，不向任何外部 CDN 或云服务发起请求。*
