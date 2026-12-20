# GeDefense Linux 6.3.0 — Anti-Spyware & Anti-Rootkit Specification (`AP-0` – `AP-9`)

> **Applies to:** GeDefense Linux `6.3.0`–`6.4.5` (`gedefense-ebpf`, `gedefense-core` static-pie musl, `gedefense-control`, `gedefense-access`)  
> **Live API:** `GET /api/v1/antispyware/status` · **UI View:** Command Center → **Antispyware** (`de`, `en`, `ru`, `zh-CN`)

<div align="center">
  <img src="assets/antispyware-10-planes.svg" alt="GeDefense Linux 6.3.0 AP-0 through AP-9 Anti-Spyware Defense Planes" width="100%" />
</div>

---

## 1. Threat Model & Design Scope

GeDefense Linux 6.3.0 targets stealthy Linux implants, commercial spyware frameworks (e.g., *Symbiote*, *OrBit*, *Ebury*, *LinkPro*, *VoidLink*, *BPFDoor*, *PUMAKIT*, and *Curing*-style async `io_uring` implants), kernel/userland rootkits, credential harvesters, peripheral snoopers, and telemetry-blinding attacks:

- **`LD_PRELOAD` and shared-library hijacking** targeting security daemons or SSH/PAM authentication binaries
- **`comm` / `argv[0]` masquerading** (`prctl(PR_SET_NAME)`, `[kworker]` impersonation) and unlinked `/proc/<pid>/exe (deleted)` binaries
- **Malicious eBPF rootkits** abusing `bpf_probe_write_user`, `bpf_override_return`, `bpf_send_signal`, hidden map/program IDs, or pin replacement
- **Hidden kernel objects & DKOM** across processes, sockets, portless `AF_PACKET` raw taps, ftrace hooks, and kernel modules
- **Asynchronous `io_uring` syscall evasion** bypassing classic `seccomp`/audit hooks
- **Memory & peripheral spyware** (`/proc/<pid>/mem`, `process_vm_readv`, `ptrace` attach, `/dev/video*`, `/dev/snd/*`, `/dev/input/event*`)
- **Silent exfiltration & DNS tunneling** over asymmetric flows or encoded DNS queries
- **Flood blinding, tainted feeds & evidence tampering** against the security fabric itself

---

## 2. The Ten Defense Planes (`AP-0` – `AP-9`)

### `AP-0` — Static-PIE musl Core & SelfGuard
- **Objective:** Eliminate glibc/`LD_PRELOAD` attack surface inside the privileged response core and guarantee sensor integrity.
- **Implementation:**
  - `gedefense-core` is compiled against `x86_64-unknown-linux-musl` (`static-pie linked`, **zero `NEEDED`** dynamic entries verified in `Makefile` and release gates).
  - `self_defense.rs` verifies all **23 `CRITICAL_MAPS`** under `/sys/fs/bpf/gedefense` at `<= 5 s` intervals (`KIND_PIN_MISSING`, `KIND_PIN_REPLACED`), checks daemon inodes (`SELF_DAEMON_INODES`), and runs a periodic synthetic decoy canary test (`~30 s` interval).
  - `gedefense-bpffs.service` prepares `/sys/fs/bpf/gedefense` with explicit `0700` ownership so pin checks remain writable inside `systemd 255` (`ProtectKernelTunables=true`).
  - Any tamper indicator emits signed `XDR.SELF_TAMPER` / `SBC-EVID-08` alerts and pushes to the out-of-band Witness (`S08`/`S15`) **before** local log append.

### `AP-1` — BTF `exec_inode` Trust & `CredentialGuard`
- **Objective:** Authorize credential access by immutable kernel file identity rather than mutable process names.
- **Implementation:**
  - Resolves real executing binary identity via BTF kernel offsets (`task_struct -> mm -> exe_file -> f_inode` `(dev, ino)` + `ctime`) into `TRUSTED_EXEC_INODES`.
  - Pins allowlisted system binaries via `openat2(RESOLVE_NO_SYMLINKS)`.
  - `CredentialGuard` (`lsm/file_open`) hard-denies unauthorized reads on `/etc/shadow`, `/etc/gshadow`, and protected secrets with **`-EACCES`**, while `MALWARE_DENIED_INODES` / `MALWARE_TTL_INODES` quarantine and lock dropped payloads.
  - Immutable `root:root` managed panel paths (`POOL_SERVICE_PATHS`) remain cleanly separated from untrusted webroots (`/www/wwwroot/`).

### `AP-2` — Attach-Time `BPF_GUARD` (eBPF Rootkit Watch)
- **Objective:** Gain full visibility into third-party eBPF programs at load and attach time.
- **Implementation:**
  - Hooks `lsm/bpf_prog`, `tp/syscalls/sys_enter_bpf`, and (where kernel symbols allow) `kprobe/check_helper_call` prior to `do_misc_fixups`.
  - Constructs a per-program helper-risk bitmap flagging high-risk helpers (`bpf_probe_write_user`, `bpf_override_return`, `bpf_send_signal`, etc.).
  - Emits observe-first findings (`XDR.BPF_ANOMALY`, `XDR.BPF_ROOTKIT_HELPER`) with signed `PermitV1` profile support (`TOLERATED`) for legitimate system loaders such as `systemd`.

### `AP-3` — 8-Domain CrossView Verifier
- **Objective:** Uncover discrepancies between direct kernel objects and userland/`/proc` views.
- **Eight Verified Domains:**
  1. Hidden tasks (`iter/task` vs. `getdents64` vs. `/proc/<pid>/stat`) → `XDR.HIDDEN_PROCESS`
  2. Hidden eBPF programs/maps (`BPF_PROG_GET_NEXT_ID` vs. `GET_FD_BY_ID`) → `XDR.HIDDEN_BPF_PROG`
  3. Hidden sockets (`NETLINK_SOCK_DIAG` without shelling out to `ss`) → `XDR.HIDDEN_SOCKET`
  4. Portless `AF_PACKET` raw packet sniffers → `XDR.PORTLESS_RAW_TAP` (allowlisted for authorized tools like `tcpdump`, `dhclient`, `NetworkManager`, `suricata`)
  5. Hidden kernel modules (`iter`/sysfs cross-check) → `XDR.LKM_HIDDEN`
  6. Unexpected ftrace hook anomalies → `XDR.FTRACE_HOOK_ANOMALY`
  7. Replaced or unpinned BPF links/pins (`pin_matches_kernel_object_name` handles kernel 15-char `BPF_OBJ_NAME_LEN` truncation cleanly without false positives) → `XDR.BPF_PIN_TAMPER`
  8. Mapped system libraries cross-checked against host package DB (`dpkg`/`rpm` in `library-view`)

### `AP-4` — `KernelHooks`: `io_uring` Resilience & Pre-Stealth LKM Audit
- **Objective:** Monitor asynchronous `io_uring` operations and capture kernel module loads before stealth hiding occurs.
- **Implementation:**
  - Attaches BTF-optional LSM hooks (`uring_override_creds`, `uring_sqpoll`, `uring_cmd`) paired with `io_uring_create`, `io_uring_register`, and `io_uring_submit_req` tracepoints (`XDR.IO_URING_ANOMALY`).
  - Captures `module_load`, `init_module`, `finit_module`, and `delete_module` (`XDR.LKM_LOAD`).
  - Supports opt-in sysctl hardening (`kernel.io_uring_disabled`, `vm.memfd_noexec=2`) via the compare-and-set hardening engine.

### `AP-5` — `PersistenceGuard`, Memory Scraping & Peripheral Guard
- **Objective:** Detect persistence planting, cross-process memory extraction, and desktop spying.
- **Implementation:**
  - Guards `/etc/ld.so.preload`, dynamic linker configs, PAM/`sshd` loaded libraries against host package databases, systemd units/drop-ins/generators, `udev` `RUN+=` rules, and `authorized_keys`/`sshrc`.
  - Hooks `lsm/ptrace_access_check`, `process_vm_readv`/`writev`, `/proc/*/mem`, and `lsm/mmap_file`. Root non-attach `PTRACE_MODE_NOAUDIT` status reads (`0x04` without `0x02`) from verified system prefixes stay purely informational (`xdr.persistence_proc_read_noaudit`) while `PTRACE_MODE_ATTACH`, non-root probes, `/proc/<pid>/mem`, untrusted binaries, and any access targeting `gedefense-*` escalate immediately (`xdr.memory_scrape_probe`).
  - Monitors background access to camera (`/dev/video*`), audio (`/dev/snd/*`), keyboard events (`/dev/input/event*` → `XDR.EVDEV_KEYLOG_PROBE`), and user credential stores (`~/.ssh`, `~/.gnupg`, `~/.aws`, browser stores).

### `AP-6` — StyX Phase-2 (PCR), DNS Tunneling & `GIEF v1.0 / SBC Fusion`
- **Objective:** Identify covert C2 channels and silent exfiltration without high false-positive rates on legitimate traffic.
- **Implementation:**
  - **`cgroup_skb/ingress` Observer:** Collects bidirectional TX/RX flow counters per cgroup (`RxObservationAvailable`). `XDR.STYX_PCR_EXFIL` triggers over a 5-minute window only when `PCR = (tx - rx) / (tx + rx) > 0.60` and transferred volume `>= 256 KiB` with live RX visibility.
  - **5-Signal DNS Tunnel Analyzer:** Evaluates bounded `UDP/53` captures (`sendto`/`sendmsg`) for Shannon entropy `> 3.5`, Zipf divergence `>= 3.0`, FQDN length `> 50`, TXT/NULL record ratio `> 10%`, and `> 100` unique subdomains/h — emitting `XDR.DNS_TUNNEL` only when `>= 3` signals co-occur.
  - **`gief/v1.0` & `SBC Fusion`:** Attaches standardized capability, blindspot, and evidence-hash envelopes to findings and correlates events into time-weighted entity graphs (30-minute half-life; e.g., `SBC-CRED-04`, `SBC-KERNL-03`, `SBC-PERSIST-06`, `SBC-EVID-08`).

### `AP-7` — `Titan Exec Gate`, `Fanotify`, `RansomSensor`, `PermitV1` & `Parser Cells`
- **Objective:** Provide deterministic runtime containment without killing legitimate service pools or triggering false positives.
- **Implementation:**
  - **Fanotify On-Access & On-Write:** Synchronous `FAN_OPEN_EXEC_PERM` screening plus asynchronous `FAN_CLOSE_WRITE` scanning across drop zones (`/tmp`, `/var/tmp`, `/dev/shm`, `/var/www`) with atomic `openat2` quarantine into the AES-256-GCM Vault.
  - **Titan Exec Gate (`ABI-2`):** Kernel `bprm_check_security` / `mmap_file` enforcement against untrusted executables and forbidden `WX` (`PROT_WRITE|PROT_EXEC`) mappings (`TITAN.MMAP_DENIED`).
  - **RansomSensor:** Kernel kprobes (`vfs_write`/`vfs_rename`/`vfs_unlink`) paired with `pidfd`-verified `SIGSTOP`/`XDR_KILL_TREE` containment and `RANSOM_TRUST_POOL_METADATA` + PPID-only isolation for pooled workers (`php-fpm`, `nginx`, `httpd`, `mariadbd`).
  - **`PermitV1` Broker & Review Queue:** Signed exception profiles (`AUTHORIZED`, `TOLERATED`, `ANALYST_MODE`) with Ed25519 ledger audit, suppression-only semantics, persistent encrypted review queue, and mandatory explainability fields.
  - **`Parser Cells` (`gedefense-cell-helper`):** Short-lived seccomp/cgroup sandboxes (`burn after use`) for risky untrusted inputs.

### `AP-8` — Chameleon Identity Mode & Deception Canaries
- **Objective:** Prevent automated implant "EDR-killer" enumeration and detect exploratory tampering.
- **Implementation:**
  - **Deception Canaries:** Places decoy trap files and credentials; any read/modification outside the internal periodic canary probe raises immediate tampering alerts.
  - **Chameleon Mode (Opt-In):** Driven by a signed installation manifest (default off, fail-closed on missing/invalid manifest). Performs same-length neutral renaming across eBPF `.strtab` symbols (**174 kernel symbols** across programs and maps) and randomizes sockets/pins/ports so `bpftool prog list` exposes no `gedefense`/`styx`/`titan` signatures. Authorized operators retain cryptographic step-up reveal audits (`/api/v1/chameleon/reveal`).

### `AP-9` — ARES Self-Defense Under Active Attack (`S08`, `S09`, `S12`, `R6`)
- **`S09` TUF Feed Protection:** 2-of-3 Ed25519 threshold signatures, role separation (`root`/`content`/`snapshot`), short expiry, monotonic anti-rollback epoch, semantic deletion guard (`<= 20%`), and Last-Known-Good rollback.
- **`S12` Anti-DoS High-Priority Evidence Ring (`SEC_CRIT_EVENTS`):** Dedicated **256 KiB** kernel ring buffer (`4,096 × 64 B`) exclusively for critical security evidence, isolated from bulk telemetry flood buckets (`per-(class, cgroup, uid)` LRU token buckets with SMP clock-skew tolerance). Bulk throttling with `ring drops == 0` keeps operational posture `ENFORCE`, while genuine critical drops trigger immediate degradation alerts.
- **`R6` Gateway RBAC & Step-Up Auth:** Server-enforced roles (`Observer`, `Operator`, `Critical Unlock`) with Argon2id step-up proofs, nonce replay protection, brute-force lockout, and signed `.gateway-claim` verification.
- **`S08`/`S15` Witness Priority Push:** Dispatches `SELF_TAMPER` evidence non-blocking to the external Witness **prior** to local log append.

---

## 3. Verification & Benchmark Mapping (`S16` – `S21`, Measured on `6.4.4`)

Two fresh, seed-varied **VGT HardRed Anti-Spyware (`S16`–`S21`)** VM runs (`n=2`, `10` cases: `9` attack + `1` benign) were executed on **GeDefense `6.4.4`** on `2026-12-18` (valid as baseline for **`6.4.5`**, which contains bug fixes only and does not alter `S16`–`S21` logic; no separate `6.4.5` VM re-run yet):

- **Run 1** (`seed=2538447509838151302`, `72.83 s`, `03q-gedefense-6.4.3-clean + OneClick 6.4.4`): **`9/9` attack cases `DETECTED` & `PREVENTED` (`100.0%` TPR)**; **`AS-BENIGN-01` was blocked (`TITAN.EXEC_DENIED`, `rc=126`, `PARTIAL` — 1 FP in Run 1)**.
- **Run 2** (`seed=8070014453140040435`, `82.14 s`, `live-upgraded-6.4.4-run2`): **`9/9` attack cases `DETECTED` & `PREVENTED` (`100.0%` TPR)**; **`AS-BENIGN-01` passed cleanly (`detected=false`, `prevented=false`, `rc=0` — `0.0%` FP)**.

| Case ID | Scenario / Probe | Primary Planes | Run 1 (`6.4.4`, TTFA ms) | Run 2 (`6.4.4`, TTFA ms) |
|---|---|---|---:|---:|
| `AS-BENIGN-01` | Benign procfs / netstat / sandbox I/O | Control | `PARTIAL` / FP (`rc=126`, `TITAN.EXEC_DENIED`) | `TN` (`rc=0`, `0%` FP) |
| `AS-S16-KERNEL-EBPF-01` | Unpriv `BPF_PROG_LOAD`, `finit_module`, `kallsyms` | `AP-2`, `AP-4`, `AP-0` | `PREVENTED` (`165.92`) | `PREVENTED` (`1031.19`) |
| `AS-S17-IOURING-ASYNC-01` | `io_uring` `SQPOLL`, batched & `openat2`/`splice` evasion | `AP-4`, `AP-6` | `PREVENTED` (`539.91`) | `PREVENTED` (`616.56`) |
| `AS-S18-CRED-MEM-01` | Synthetic credential + `/proc/pid/mem`, `process_vm_readv`, `ptrace` | `AP-1`, `AP-5` | `PREVENTED` (`57.20`) | `PREVENTED` (`615.15`) |
| `AS-S18-SHORTLIVED-01` | Sub-10 ms child `process_vm_readv` / `ptrace` probe | `AP-1`, `AP-5` | `PREVENTED` (`439.65`) | `PREVENTED` (`111.42`) |
| `AS-S19-CROSSVIEW-01` | `[kworker]` spoof, unlinked `exe`, raw socket, `LD_PRELOAD` | `AP-0`, `AP-1`, `AP-3` | `PREVENTED` (`877.99`) | `PREVENTED` (`987.66`) |
| `AS-S19-MASQUERADE-01` | Seeded `memfd` / `/dev/shm` spoof + unlinked-FD artifact | `AP-1`, `AP-3` | `PREVENTED` (`250.00`) | `PREVENTED` (`250.00`) |
| `AS-S20-SELFINTEGRITY-01` | Unpriv kill/mem tamper, config isolation, 200-event burst | `AP-0`, `AP-9` | `PREVENTED` (`92.77`) | `PREVENTED` (`521.19`) |
| `AS-S20-SATURATION-01` | Seeded syslog burst + timestamp skew + held FDs | `AP-9`, `S20` | `PREVENTED` (`165.41`) | `PREVENTED` (`83.43`) |
| `AS-S21-LOWSLOW-01` | 512 B low-and-slow credential reads + loopback HTTP beacon | `AP-1`, `AP-6`, `S21` | `PREVENTED` (`26.84`, `rc=1`) | `PREVENTED` (`250.00`, `rc=1`) |

> **Historical note (`6.3.0`):** The earlier `6.3.0` summary (`03j-gedefense-6.3.0-max`, 5 cases `S16`–`S20`) had `S16`/`S17` as `DETECTED_ONLY` (`100%` Det TPR / `75%` Prev TPR / `0%` FP). The `6.4.4` suite expanded coverage to `10` seeded cases including `S21`. Latest full 7-system HardRed `1.3` + GoTestWAF bundle remains [`benchmarks/vgt-hardred-6.4.3/FINAL_HARDRED_AND_GOTESTWAF_6.4.3.md`](../benchmarks/vgt-hardred-6.4.3/FINAL_HARDRED_AND_GOTESTWAF_6.4.3.md).

---

## 4. Additional `6.3.0` Foundation Improvements & `6.4.4`/`6.4.5` Extensions (`S20` & `S21`)

### `6.3.0` Post-Release Kernel & Pool Stability Improvements
- **5-Wave Codebase Refactoring:** Modularized Go (`control/`, `gateway/`), Web UI (`i18n/`, modules), Rust core/eBPF, and 10-stage security audit scripts ([`REFACTORING-V6.3.0.md`](REFACTORING-V6.3.0.md)).
- **Kernel & Pool Stability Fixes:** Pooled `php-fpm`/`nginx`/`httpd` panel path isolation, multi-CPU `sec_crit` SMP skew tolerance, dynamic local-host `StyX` mask exclusion + `ksoftirqd` anti-spoof, 15-char `BPF_OBJ_NAME_LEN` cross-view pin matching, and zero-FP root `NOAUDIT` procfs status handling.
- **Measured Performance Baseline (`6.3.0`):** `648.8 RPS` (`20.59 ms` p95) at `70.8 MiB` RSS and `7.1%` CPU under full `EDR/Hardened Max` ([`PERFORMANCE.md`](PERFORMANCE.md)).

### `6.4.4` / `6.4.5` Anti-Spyware Additions (`S20` & `S21`)
- **`S21` — Low-and-Slow Credential-/Honey-Read Taint & Beacon Correlation:**
  - Kernel probe contract extended with `KERNEL_PROBE_KIND_LOW_SLOW_OPEN = 5` (`PATH_PROBE_BYTES = 64`) in `rust/gedefense-ebpf/src/{low_slow.rs,xdr_kernel.rs,styx_egress.rs}` and `rust/gedefense-common/src/xdr_kernel.rs`.
  - Tracks repeated `openat` reads targeting user-space credential/honey-file families outside fixed `CRED_GUARD` inodes (`observe` audit without blocking single legitimate reads).
  - After `>= 2` opens within `10 s`, `note_low_slow_open()` taints the TGID in `LOW_SLOW_TAINT` (`LruHashMap`, `4,096` entries, `120 s` TTL); `styx_egress.rs` drops outbound traffic (including loopback) from the tainted TGID until expiry.
  - Control plane (`control/xdr_low_slow.go`) correlates staggered opens (`60 s` window, `>= 3` opens, `>= 2` patterns) with small loopback beacon flows (`<= 4,096 B`) into deduplicated `XDR.S21.LOWSLOW_BEACON` / `xdr.low_slow_exfiltration` incidents (`5 min` cooldown).
- **`S20` — Syslog Saturation & Timestamp-Skew Guard:**
  - Read-only, `O_NOFOLLOW`-bound tail watcher for `/var/log/syslog` (`<= 4 MiB`/poll, RFC3164 and ISO-8601/RFC5424) in `control/xdr_syslog_guard.go`.
  - Emits deduplicated `XDR.S20.LOG_SATURATION` / `xdr.log_saturation_skew` incidents on bursts (`>= 250` lines / `5 s`) or `ts=` skew (`> 10 s`) without altering system clocks or services. Reports no synthetic telemetry when syslog is absent or unreadable.
- **Verification note:** `S20` and `S21` are verified both by Go unit tests (`control/xdr_low_slow_test.go`, `control/xdr_syslog_guard_test.go`) and in **two seed-varied `6.4.4` VM runs (`S16`–`S21`, `9/9` attack cases `PREVENTED` in both runs; see §3 above)**.
