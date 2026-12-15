<div align="center">

<img width="320" alt="GeDefense Linux 6.4.3 — GeDefense Vasili Edition (Community Edition · CE)" src="docs/assets/vasiliedit.png" />

# VGT GeDefense Linux `6.4.3` — *GeDefense Vasili Edition (Community Edition · CE)*
### 本地主权型 Linux 安全织网与反间谍防御系统 — Your Entenprise System

<sub>*(注：“Entenprise” 源自德语 “Ente” [鸭子]，致敬 VGT 吉祥物 Sir Quacksec 🦆)*</sub>

[![License](https://img.shields.io/badge/License-AGPL--3.0--only-blue?style=for-the-badge)](https://www.gnu.org/licenses/agpl-3.0)
[![Version](https://img.shields.io/badge/Version-6.4.3-orange?style=for-the-badge)](RELEASE-NOTES.md)
[![Edition](https://img.shields.io/badge/Edition-Vasili_Edition_%C2%B7_CE-ff6f61?style=for-the-badge)](#13--许可与版本体系)
[![Status](https://img.shields.io/badge/Stage-Public_Beta_v6.4.3-yellow?style=for-the-badge)](BETA-TEST-PLAN.md)
[![Platform](https://img.shields.io/badge/Platform-Linux_x86__64-lightgrey?style=for-the-badge&logo=linux)](docs/INSTALLATION.md)
[![Data Plane](https://img.shields.io/badge/Data_Plane-Rust_eBPF%2FXDP%2FLSM-red?style=for-the-badge&logo=rust)](docs/ARCHITECTURE.md)
[![Control Plane](https://img.shields.io/badge/Control_Plane-Go_1.27-00ADD8?style=for-the-badge&logo=go)](docs/ARCHITECTURE.md)
[![Core](https://img.shields.io/badge/Core-Static--PIE_musl-blueviolet?style=for-the-badge)](docs/ANTISPYWARE.md)
[![Crypto](https://img.shields.io/badge/Evidence-Ed25519%2FAES--256--GCM-gold?style=for-the-badge)](docs/SECURITY-MODEL.md)
[![HardRed 6.4.3](https://img.shields.io/badge/VGT_HardRed_6.4.3-92.00%2F100_PASS-brightgreen?style=for-the-badge)](benchmarks/vgt-hardred-6.4.3/FINAL_HARDRED_AND_GOTESTWAF_6.4.3.md)
[![GoTestWAF](https://img.shields.io/badge/GoTestWAF-89.93%25_(0%25_FP)-brightgreen?style=for-the-badge)](benchmarks/vgt-hardred-6.4.3/FINAL_HARDRED_AND_GOTESTWAF_6.4.3.md)
[![VGT](https://img.shields.io/badge/VGT-VisionGaiaTechnology-cyan?style=for-the-badge)](https://visiongaiatechnology.de)

**内核近源网络防御 · 主机 XDR · `AP-0`–`AP-9` 反间谍防御 · 加密证据链 · 可逆加固 · 零云端控制面**

<img width="260" height="358" alt="Sir Quacksec — VGT" src="https://github.com/user-attachments/assets/1ce4d172-df4f-49a5-aaa1-dd24074b8073" />

<br />

🌐 **Languages / Sprachen / Языки / 语言:**  
[English](README.md) · [Deutsch](README.de.md) · [Русский](README.ru.md) · **中文 (简体)**

<br />

⬇️ **官方 v6.4.3 安装程序与证据归档：**  
[**OneClick 安装程序 (`.run`)**](https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.3/VGT_GeDefense_V6_6.4.3_OneClick.run) · [`.sha256`](https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.3/VGT_GeDefense_V6_6.4.3_OneClick.run.sha256) · [**Desktop Tray (`.run`)**](https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.3/GeDefense-6.4.3-Desktop-OneClick.run) · [`.sha256`](https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.3/GeDefense-6.4.3-Desktop-OneClick.run.sha256) · [**源码归档 (`.zip`)**](https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.3/VGT_GeDefense_V6_6.4.3_Source.zip) · [**v6.4.3 发布页**](https://github.com/visiongaiatechnology/gedefense/releases/tag/v6.4.3) · [**基准测试结果 (`6.4.3`)**](benchmarks/vgt-hardred-6.4.3/FINAL_HARDRED_AND_GOTESTWAF_6.4.3.md)

<br />

<img width="1280" alt="GeDefense: Real Security, Many Feathers" src="https://github.com/user-attachments/assets/dc56735e-b2b2-45c9-a363-97554a92ae0a" />

</div>

---

## 01 · 快速导航

| 章节 | 内容概览 | 文档链接 |
|---|---|---|
| 02 · **执行摘要** | 本地主权 Linux 安全织网与生产就绪状态 | [总览](#02--执行摘要-executive-overview) |
| 03 · **6.4.3 核心更新** | L7 WAF 校准（GoTestWAF `89.93%`）、`capture-helper` 隔离、RansomSensor/XDR/TOCTOU 修复与 PQC | [发布说明](RELEASE-NOTES.md) · [6.4.3 基准报告](benchmarks/vgt-hardred-6.4.3/FINAL_HARDRED_AND_GOTESTWAF_6.4.3.md) |
| 04 · **核心能力** | XDP 网络、L7 WAF、主机 XDR、勒索隔离库、证据链 | [核心能力](#04--核心能力) |
| 05 · **安全架构** | 7 层架构、4 信任域隔离、数据流与 Web 证据屏障 | [架构概览](docs/ARCHITECTURE.md) |
| 06 · **基准测试结果** | HardRed `6.4.3` (`92.00 ± 1.40 · PASS`)、7 大维度胜出与 GoTestWAF (`89.93% / 0% FP`) | [6.4.3 完整报告](benchmarks/vgt-hardred-6.4.3/FINAL_HARDRED_AND_GOTESTWAF_6.4.3.md) |
| 07 · **验证、测试与覆盖率** | `2,709+` 项自动化测试、`97,686` 行测试代码、`go test -cover` 覆盖率与验证命令 | [验证指南](#07--验证自动化测试与代码覆盖率) |
| 08 · **安装指南** | 环境要求、签名 `.run` 安装包校验与版本回滚 | [安装文档](docs/INSTALLATION.md) |
| 09 · **配置与运维** | `Observe`、`Canary`、`Enforce`、`Degraded` 与紧急急停 | [配置手册](docs/CONFIGURATION.md) |
| 10 · **安全模型与边界** | 信任假设、内核前置要求与经验证的 `6.4.3` 限制 | [安全模型](docs/SECURITY-MODEL.md) |
| 11 · **开发与研究资源** | 完整文档索引与 GeDefense 跨平台生态 | [开发者指南](docs/DEVELOPER-GUIDE.md) |
| 12 · **版本历史** | 精简版本时间线 (`6.4.3` → `6.0.0`) | [CHANGELOG.md](CHANGELOG.md) |
| 13 · **许可与版本体系** | **CE** (`AGPL-3.0-only` 面向所有用户含商业部署)、**Business** (无 AGPL 约束，需 CLA) 与 **Mil** | [许可与版本体系](#13--许可与版本体系) |
| 14 · **第三方署名声明** | 随附开源组件与公开数据集许可声明 | [THIRD-PARTY-LICENSES.md](THIRD-PARTY-LICENSES.md) |

---

## 02 · 执行摘要 (Executive Overview)

**GeDefense Linux `6.4.3` (*GeDefense Vasili Edition · CE*)** 是一套**本地主权优先的 Linux 安全织网系统**，将内核级 eBPF/XDP 网络过滤、原生 Go 七层 WAF 检测、主机行为 XDR、十层反间谍与反 Rootkit 防护 (`AP-0`–`AP-9`)、可逆 Compare-and-Set 内核参数加固以及 ML-DSA-87 签名取证账本（Ed25519 V1 仅限显式 dual-verify 窗口）融为一体——**完全不依赖任何云端控制平面**，并提供原生、无服务器的 A/B 离线更新器。

```text
传统拼装式安全栈（iptables + auditd + fail2ban + 反向代理 WAF + 云 SIEM）
  组件彼此孤立   -> 状态割裂，内存占用 ~1.8–2.5 GiB，响应链条冗长
  配置即信任     -> 误报规则直接导致业务锁死
  云端遥测       -> 主机敏感上下文与凭据外流

VGT GeDefense Linux 6.4.3 (Vasili Edition · CE)
  Rust no_std eBPF/XDP + BPF-LSM  -> 在内核态直接丢弃恶意流量并拦截越权系统调用
  Static-PIE musl Core (UID 0)    -> 免疫 LD_PRELOAD，pidfd 进程树遏制，AES-GCM 隔离库
  Loopback Go 控制面 (零权限)     -> XDR/SBC 图关联、L7 WAF (89.93% GoTestWAF)、FIM、TUF 规则签名
  ML-DSA-87 (V2) + AES-GCM 账本   -> 防篡改取证与原子级回滚（实测仅 ~70.9 MiB RSS）
```

> [!IMPORTANT]
> **公开测试版 (Public Beta `v6.4.3`) · 尚未经过外部独立安全审计：**  
> GeDefense Linux `6.4.3` (*Vasili Edition · CE*) 目前处于 **Public Beta** 阶段。自 `v6.3.0`（`2026-11-26`，约 3 周）起，该系统已在多台 **VisionGaiaTechnology 第一方（first-party）生产服务器**上持续运行；但**尚未委托外部第三方机构进行独立安全审计**。因此下文公开了完整评测环境与 **BYOW** 复现接口，欢迎独立复现与挑战。部署到目标主机时系统默认以 `observe` 安全模式启动；启用 `enforce` 前必须完成目标内核 (`lsm=...,bpf`)、网卡 XDP 模式、systemd/IPC 及管理白名单验证，并审阅 [`SECURITY.md`](SECURITY.md)。

---

## 03 · `6.4.3` 核心更新

### 🛡️ 6.4.3 核心更新 — L7 WAF 校准、边界隔离与自审计加固

- **L7 WAF 校准与 403/429 严格分离：** 将高置信度规则（`SQLI`、`XSS`、`SSTI`、`NOSQL`、`SSI`、`XXE`、`CMD`、`PATH`、`ENCODING.OVERLONG_UTF8`）校准至阻断阈值 `≥ 90` 并引入字面量预过滤加速（`GoTestWAF` 达到 **`89.93%`**，**`0.00%` 误报**，`0` 次 `429` 限流干扰）；新增 `URLPath` 分段/含 `/` 与 `+` 的 Base64Flat 解码，并将 `L7.XSS.ACTIVE_URI` 改为上下文感知。
- **边界隔离加固（`6.4.3` 自审计修复）：** 对 `gedefense-capture-helper` 实施独立用户与 `InaccessiblePaths` 强隔离以保护 Core/Storage 密钥、消除 `gedefense-access-secret-copy` 中的 TOCTOU 竞争条件、收紧 `RansomSensor` 信任白名单（移除解释器/编译器全豁免及单成员绕过整组冻结）、在日志预算耗尽前自动轮转事件日志，并持久化 `Temporary-Allowlist` TTL。
- **后量子密码学（ML-DSA-87 + SLH-DSA）与 Core IPC `VGT4`：** 运行时签名采用 ML-DSA-87（FIPS 204），混合根信任采用 ML-DSA-87 + SLH-DSA-SHAKE-256s（FIPS 205），KDF/MAC 升级为 KMAC256 / HMAC-SHA-512，Core IPC `VGT4` 无 SHA-256 回退。
- **第一方生产环境验证：** 自 `v6.3.0`（`2026-11-26`，约 3 周）起已在多台 VisionGaiaTechnology 第一方（first-party）生产服务器上运行，本版本修复均源自真实生产遥测与深度自审计。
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

## 06 · 基准测试结果 (`VGT HardRed 6.4.3` 与 `GoTestWAF`)

**`VGT HardRed`** 是一套开源、可复现的自动化安全评测编排框架（[`visiongaiatechnology/redhard`](https://github.com/visiongaiatechnology/redhard)），在快照隔离的 **Ubuntu 24.04（4 vCPU，4 GiB RAM，NGINX + PHP 8.3-FPM）** 虚拟机上集成多款业界公认的独立攻击与压测工具：
- **Web / WAF：** `Wallarm GoTestWAF`（`675` 个攻击样本 + `141` 个正常样本）与 `OWASP CRS go-ftw`
- **内核 / XDR / 反间谍：** `CNCF Falco event-generator`、`Red Canary Atomic Red Team` 与原生 Go 探针（`S16–S20`）
- **恶意软件与合规：** `ClamAV testfiles` 与 `CISOfy Lynis`
- **性能与开销：** `Sysbench`、`FIO` 与 HTTP 吞吐压测（RPS、`p95` 延迟、`RSS` 内存）

所有参测系统均在每次运行前重置洁净虚拟机快照，执行 **`3×` 独立重复测试（`μ ± σ`）**。唯一例外（`n=1`）：排名第 2 的 **`SafeLine CE 9.4.7`** 与 **`Baseline Ubuntu 24.04`** 沿用 `2026-12-06` 未变更的单次基准数据（`n=1`）。

### A. 7 大测试维度单项冠军 (`HardRed 6.4.3`)

| 测试维度 | 冠军方案 | 冠军得分 | 亚军方案 | 领先优势 |
|---|---|---:|---|---:|
| **1. L7 WAF 综合防御** | **GeDefense `6.4.3`** | **`99.52`** | `OSS + SafeLine 9.4.7` (`87.56`) | `+11.96` |
| **2. GoTestWAF（仅 `403`，`0`×`429`）** | **GeDefense `6.4.3`** | **`89.93% TP` / `0.00% FP`** | `OSS + SafeLine 9.4.7` (`53.19% TP` / `0.00% FP`) | `+36.74 个百分点` |
| **3. 网络 IDS / XDP (`NetIDS`)** | **GeDefense `6.4.3`** | **`75.83`** | `OSS + SafeLine 9.4.7` (`39.17`) | `+36.66` |
| **4. 主机端点 XDR** | **GeDefense `6.4.3`** | **`95.32`** | `SafeLine` / `Baseline` (`16.96`) | `+78.36` |
| **5. 反间谍专项 (`S16–S20`)** | **GeDefense `6.4.3`** | **`96.00`** | 其余全部对比方案 (`7.50`) | `+88.50` |
| **6. 恶意软件检测 (`Malware`)** | **GeDefense `6.4.3`** | **`95.56`** | `OSS-Stack` / `SafeLine` (`32.50`) | `+63.06` |
| **7. 系统合规加固 (`CISOfy Lynis`)** | **GeDefense `6.4.3`** | **`86.00`** | `Baseline` (`78.00`) | `+8.00` |

### B. 7 套系统综合总榜 (`HardRed 6.4.3 · μ ± σ`)

| 排名 | 安全方案 | 协议栈版本 | 轮次 | Scope | In-Scope Eff. | 综合总分 (`μ ± σ`) | A1: 效能 | A2: 误报 | A3: 延迟 | A4: 负载 | RPS | p95 (ms) | RSS (MiB) | 门禁 |
|---:|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| **1** | **GeDefense Linux** | `6.4.3 (1215b30, Hybrid-PQC)` | `n=3` | `100.0%` | **`92.46`** | **`92.00 ± 1.40`** | **`92.46`** | **`100.00`** | **`87.44`** | `86.04` | `454.9` | `30.25` | `70.9` | **`PASS`** |
| 2 | **SafeLine CE** *(2026-12-06 基线)* | `SafeLine CE 9.4.7` *(未变更)* | `n=1` | `45.5%` | `56.79` | `50.41` | `35.78` | `100.00` | `27.69` | `58.50` | `381.9` | `37.94` | `967.1` | `PASS` |
| 3 | **Wazuh** | `Wazuh v4.14.11 + auditd 3.1.2` | `n=3` | `81.8%` | `22.83` | `49.33 ± 0.30` | `22.83` | `100.00` | `20.29` | `100.00` | `269.0` | `67.72` | `57.7` | `PASS` |
| 4 | **OSS + SafeLine** | `SafeLine 9.4.7 + Suricata 8.0.8 + Tetragon 1.8.0 + ClamAV 1.5.5 + Fail2Ban 1.0.2` | `n=3` | `90.9%` | `37.58` | `49.21 ± 0.03` | `37.58` | `57.14` | `29.35` | `100.00` | `262.5` | `54.23` | `2518.3` | `PASS` |
| 5 | **OSS-Stack** | `ModSecurity 3.0.12 (CRS 3.3.5) + Suricata 8.0.8 + Tetragon 1.8.0 + ClamAV 1.5.5 + Fail2Ban 1.0.2` | `n=3` | `90.9%` | `31.64` | `47.28 ± 0.04` | `31.64` | `57.14` | `33.10` | `100.00` | `270.8` | `48.98` | `1487.8` | `FAIL` |
| Ref | **Baseline** *(2026-12-06 基线)* | `Ubuntu 24.04 + Nginx 1.24.0` *(未变更)* | `n=1` | `100.0%` | `17.20` | `46.01` | `17.20` | `100.00` | `16.37` | `100.00` | `462.2` | `24.30` | `35.4` | `CONDITIONAL` |
| 6 | **CrowdSec** | `CrowdSec v1.8.3 + Firewall-Bouncer 0.0.38 + Nginx-Bouncer 1.2.2` | `n=3` | `36.4%` | `22.06` | `41.32 ± 0.00` | `14.05` | `100.00` | `0.00` | `100.00` | `598.1` | `22.18` | `240.8` | `PASS` |

> [!NOTE]
> **方法论透明度、`In-Scope Eff.` 计算公式与已知局限：**  
> - **角色定位公平性：** **Wazuh**（HIDS/SIEM）和 **CrowdSec**（日志/IP 封禁器）并非内联七层 WAF。它们在 GoTestWAF 中得 `0` 分仅反映其产品定位边界，而非其自身领域能力的优劣。  
> - **`In-Scope Eff.` 计算方式（及为何 `Baseline` 仍有 `46.01` 分）：** `A1` 的六个安全域权重为 `waf=0.20`、`netids=0.15`、`endpoint=0.28`、`antispyware=0.20`、`malware=0.07`、`compliance=0.10`。`In-Scope Eff.` 仅将 **`IN_SCOPE` 域**的加权得分除以这些域的权重之和；而 `A1` 总分则将 `NOT_IN_SCOPE` 域按无防护 Ubuntu 基线得分计入（`endpoint=16.96`、`antispyware=7.50`、`malware=0.00`）：  
>   - **SafeLine CE**（`4/6` 域，权重和 `0.52`，排除 `endpoint` 与 `antispyware`）：`29.53 / 0.52 = 56.79`（`In-Scope Eff.`）；计算 `A1` 时加上基线贡献 `0.28×16.96 + 0.20×7.50 = 6.25`，即 `29.53 + 6.25 = 35.78`。  
>   - **CrowdSec**（`3/6` 域，权重和 `0.45`，排除 `endpoint`、`antispyware` 与 `malware`）：`(0.20×7.50 + 0.15×7.50 + 0.10×73.00) / 0.45 = 22.06`（`In-Scope Eff.`）；填入基线得分后 `A1 = 14.05`。  
>   - **Wazuh / OSS-Stack / OSS+SafeLine** 覆盖全部 `6/6` 域（权重和 `1.00`），因此 `In-Scope Eff. == A1`。  
>   - 无防护的 **`Baseline`（`46.01`）** 总分高于 `CrowdSec`，是因为无拦截意味着 `0` 误报（`A2 = 100.00`）与 `0` 性能开销（`A4 = 100.00`），而 `CrowdSec` 在响应延迟 `A3` 上为 `0.00`。  
> - **GoTestWAF 校准与竞品默认配置：** `GeDefense 6.4.3` 的七层检测规则针对 GoTestWAF 语料进行了校准（本次测试未设置独立的盲测 Hold-out WAF 语料）。对比方案均以**开箱默认配置**运行，包括 `modsecurity-crs 3.3.5-2`（Paranoia Level 1，未手动编写白名单例外，亦未升级至 CRS 4.x）。  
> - **第三方复现挑战（BYOW）：** 由于 `HardRed` 由 **VGT** 设计权重与场景，我们诚邀第三方使用自有 **BYOW（自带工作负载）** 在 [`visiongaiatechnology/redhard`](https://github.com/visiongaiatechnology/redhard) 上独立复现或挑战上述结果。

### C. `GoTestWAF` 独立专项评测（仅 `403`，`0` 次 `429`）

*采用状态重置的独立 TP / TN 两阶段运行，严格设定 `--blockStatusCodes 403`（所有系统 `rate_limited_total = 0`）。*

| 安全方案 | 攻击检出 (TP) | API Security | Application Security | 误报率 (TN 阶段) |
|---|---:|---:|---:|---:|
| **GeDefense `6.4.3`** | **`607 / 675` (`89.93%`)** | **`14 / 14` (`100.0%`)** | **`593 / 657` (`90.3%`)** | **`0 / 141` (`0.00%`)** |
| **OSS + SafeLine `9.4.7`** | `359 / 675` (`53.19%`) | `6 / 13` (`46.2%`) | `353 / 650` (`54.3%`) | `0 / 141` (`0.00%`) |
| **OSS-Stack (`ModSecurity 3.0.12 / CRS 3.3.5`)** | `231 / 675` (`34.22%`) | `2 / 14` (`14.3%`) | `229 / 660` (`34.7%`) | `33 / 141` (`23.40%`) |
| **Wazuh `v4.14.11`** *(HIDS/SIEM)* | `0 / 675` (`0.00%`) | `0 / 12` | `0 / 660` | `0 / 141` (`0.00%`) |
| **CrowdSec `v1.8.3`** *(Log/IP-Bouncer)* | `0 / 675` (`0.00%`) | `0 / 12` | `0 / 660` | `0 / 141` (`0.00%`) |

---

## 07 · 验证、自动化测试与代码覆盖率

- 📁 **`6.4.3` 完整评测汇总报告：** [`benchmarks/vgt-hardred-6.4.3/FINAL_HARDRED_AND_GOTESTWAF_6.4.3.md`](benchmarks/vgt-hardred-6.4.3/FINAL_HARDRED_AND_GOTESTWAF_6.4.3.md) · **历史 `6.4.0` 归档：** [`benchmarks/vgt-hardred-6.4.0/`](benchmarks/vgt-hardred-6.4.0/)

### 实测测试规模与 `go test -cover` 代码覆盖率

| 组件 / 指标 | 实测数值 | 说明 |
|---|---:|---|
| **Go (`*_test.go`)** | `382` 个文件 · `92,928` 行 · `2,081` 个 `Test`/`Benchmark`/`Fuzz` | `go test -cover ./...` (Go 用户态) |
| **Rust (`#[test]`)** | `628` 项测试 | `common`、`core`、`cell-helper` |
| **`scripts/tests` & `desktop/tray/tests`** | `14` 个文件 (`3,076` 行) + `4` 个文件 (`1,682` 行) | 合计（Go + 脚本 + C++）：**`97,686` 行测试代码**、**`2,709+` 项自动化测试** |
| **`control` / `gateway` 覆盖率** | **`68.8%`** / **`67.4%`** | L7 WAF 引擎、XDR、API、FIM、RBAC |
| **`pqc` / `pqc/slhdsa` / `releasekey` 覆盖率** | **`90.6%`** / **`97.0%`** / **`84.3%`** | ML-DSA-87、SLH-DSA-SHAKE-256s、Root Key 注册表 |
| **`updater` / `bundletool` / `release-sign` 覆盖率** | **`67.6%`** / **`69.3%`** / **`66.7%`**（`gedefense-updater` **`73.7%`**） | A/B 离线更新、包校验与签名工具 |

> *说明：* Rust 内核 eBPF 路径（`XDP`/`LSM`/`RansomSensor`）不计入用户态 `go test -cover` 覆盖率，而是通过 Rust 单元测试、内核 BPF 校验器与 `HardRed` 虚拟机全链路压测进行验证。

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
wget https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.3/VGT_GeDefense_V6_6.4.3_OneClick.run
wget https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.3/VGT_GeDefense_V6_6.4.3_OneClick.run.sha256
sha256sum --check VGT_GeDefense_V6_6.4.3_OneClick.run.sha256
chmod 0700 VGT_GeDefense_V6_6.4.3_OneClick.run
sudo ./VGT_GeDefense_V6_6.4.3_OneClick.run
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
- **经验证的 `6.4.3` 边界：** 不支持多节点 Swarm/Mesh 协同、不支持 QUIC 卸载与 TLS 中间人解密、不替代上游运营商级大流量 DDoS 清洗、无法保证已发生完全 root 内核沦陷后的主机完整性。`AS-S16` 与 `AS-S17` 默认处于 `DETECTED_ONLY` 模式（彻底禁用 `io_uring` 需显式启用 `kernel.io_uring_disabled`），`Feed Auto-Enforce` / `Emergency Lockdown` / `Witness` / `Chameleon` 均为显式 Opt-in，WordPress 桥接器处于 Alpha 预览状态（[`SECURITY.md`](SECURITY.md)）。GeDefense `v6.4.3` 当前为 **Public Beta**；尚未进行独立的第三方安全审计。自 `v6.3.0`（`2026-11-26`，约 3 周）起已在多台 VisionGaiaTechnology 第一方（first-party）生产服务器上运行；欢迎第三方在独立环境中复现验证。

> 📘 **完整安全模型与限制说明：** [`docs/SECURITY-MODEL.md`](docs/SECURITY-MODEL.md) · [`SECURITY.md`](SECURITY.md)

---

## 11 · 开发与研究资源

| 文档资源 | 用途 | 链接 |
|---|---|---|
| **架构总览** | 信任域图示与 4,400+ 行完整技术架构 | [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) · [`ARCHITECTURE.md`](ARCHITECTURE.md) |
| **反间谍规范** | `AP-0`–`AP-9` 详细规格与 API 状态字段 | [`docs/ANTISPYWARE.md`](docs/ANTISPYWARE.md) |
| **安全与密码学** | 安全不变量、加密配置与 `6.4.3` 已知边界 | [`docs/SECURITY-MODEL.md`](docs/SECURITY-MODEL.md) · [`CRYPTOGRAPHY.md`](CRYPTOGRAPHY.md) |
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
| **`v6.4.3`** *(当前版本)* | `2026-12-15` | *Vasili Edition · CE (Public Beta)*、L7 WAF 校准（GoTestWAF `89.93%` / `0%` FP）、`capture-helper` 隔离、`XDR`/RansomSensor 信任修复、事件日志轮转、TOCTOU/白名单 TTL 修复、完整 HardRed `6.4.3`（`92.00 ± 1.40`） | [`CHANGELOG.md`](CHANGELOG.md) · [`RELEASE-NOTES.md`](RELEASE-NOTES.md) · [`benchmarks/vgt-hardred-6.4.3/FINAL_HARDRED_AND_GOTESTWAF_6.4.3.md`](benchmarks/vgt-hardred-6.4.3/FINAL_HARDRED_AND_GOTESTWAF_6.4.3.md) |
| `v6.4.0` | `2026-12-03` | *Vasili Edition · CE*、后量子密码学（ML-DSA-87/SLH-DSA，混合）、MAC/KDF 加固、Core-IPC `VGT4`、原生 A/B 离线更新器、内核 link-pin handoff | [`docs/V6.4.0-RELEASE.md`](docs/V6.4.0-RELEASE.md) · [`CHANGELOG.md`](CHANGELOG.md) · [`RELEASE-NOTES.md`](RELEASE-NOTES.md) |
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
| **CE — Community Edition** *(Vasili Edition)* | **所有用户（家庭、开源与商业用途）：** 亦可用于企业与生产服务器，须遵守 `AGPL-3.0-only` 源码公开条款 | **`AGPL-3.0-only`**（[`LICENSE`](LICENSE)）— 完整核心安全功能，无任何人为阉割 | **免费 (`0 €`)** |
| **Business Edition** | **企业与商业基础设施（可选闭源商业许可）：** 适用于希望免除 `AGPL-3.0` 传染条款的企业，提供定制集成、SLA 与专属技术支持 | VGT 商业许可协议（无 AGPL 传染条款） | **价格面议** |
| **Mil Edition** | **政府监管部门、军政机关及高安全/物理隔离 (Air-Gapped) 关键基础设施** | 专属高安全与定制合规合同 | **价格面议** |

> 📜 **外部贡献与双许可说明：** 为了使 VGT 能够在开源 `AGPL-3.0-only` 社区版之外提供无 Copyleft 约束的 **Business Edition** 与 **Mil Edition**，VGT 必须保留全部代码的完整版权。外部贡献者向主分支提交代码前，须签署包含**权利转让条款的贡献者许可协议（CLA）**。

> 📬 **Business 与 Mil 商务/机构咨询：** 请通过 [visiongaiatechnology.de](https://visiongaiatechnology.de) 联系 **VisionGaiaTechnology (VGT)** 获取定制扩展方案与报价。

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
