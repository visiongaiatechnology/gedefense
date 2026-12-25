# Welle 6 — Rust-Submodul-Karte (Stand 2026-12-24, Commit folgt)

**Zweck:** Navigation der in Welle 6 (ohne Logik-/ABI-Änderung) in Submodule gesplitteten Rust-Dateien. Alte Pfade in historischen Berichten/CHANGELOG bleiben als Zeitdokument stehen; für den aktuellen Baum gilt diese Karte. Modul-Kopfzeilen in den neuen Dateien wiederholen den Zweck.

## `rust/gedefense-ebpf/src/`

| Alt (Z. ) | Neu (Z.) | Inhalt |
| --- | --- | --- |
| `styx_egress.rs` (1226) | `styx_egress/mod.rs` (214) | Modulbaum, Map-/Programm-Verdrahtung, `gedefense_egress`, `styx_flow_observation_enabled` |
| | `styx_egress/parse.rs` (310) | gebündelter `EgressPacket`-Parser (`parse_egress_packet`) |
| | `styx_egress/policy.rs` (465) | Policy-/Port-/CIDR-Entscheidung, Maps |
| | `styx_egress/flow.rs` (279) | Flow-Telemetrie/Beacon-Beobachtung, `telemetry_budget_allow`-Nutzung |
| | `styx_egress/dns.rs` (36) | DNS-bezogene Helfer |
| `titan_exec.rs` (1024) | `titan_exec/mod.rs` (458) | ABI-Konstanten/Offsets, Programme `gedefense_titan_exec_bprm`/`_mmap`, Probe-Orchestrierung |
| | `titan_exec/allowlist.rs` (247) | `titan_path_denied`, `titan_untrusted_file`, `titan_decide` |
| | `titan_exec/hooks.rs` (244) | LSM-Hooks `bprm_check_security` / `mmap_file` |
| | `titan_exec/events.rs` (145) | Event-/Telemetrie-Ausgabe |
| `xdr_kernel.rs` (779) | `xdr_kernel/mod.rs` (104) | Modulbaum, `ptrace`-Programm, gemeinsame Helfer |
| | `xdr_kernel/exec.rs` (161) | `execve`/`execveat`-Kprobes, `emit_kernel_probe`, `flush_pending_exec_argv` |
| | `xdr_kernel/cred.rs` (468) | `openat`/`openat2`/`symlinkat`/`symlink`/`getname_flags_ret` |
| | `xdr_kernel/ring.rs` (110) | XDR-Kernel-Ring-/Map-Definitionen, `telemetry_budget_allow`-Nutzung |

Alle neuen Dateien ≤ 500 Zeilen; `main.rs`, `maps.rs`, `ingress_flow.rs`, `dns_capture.rs`, `sec_crit.rs` u. a. unverändert. Die 7 XDR-Maps zogen von `xdr_kernel.rs` nach `xdr_kernel/ring.rs`; alle übrigen Maps bleiben in `maps.rs`. Externe Modul-Pfade (`styx_egress::{EgressPacket, parse_egress_packet, styx_flow_observation_enabled}`, `titan_exec::{titan_offsets, titan_probe, TitanOffsets, ...}`, `xdr_kernel::{emit_kernel_probe, flush_pending_exec_argv}`) blieben erhalten.

**ABI-/Verifier-Evidenz (ext4-Kopie, nightly-2026-07-16):** eBPF-Release-Build Exit 0 (gleiche 1 vorbestehende Linker-Warnung). `.o`: 630.840 → 630.904 B; 43/43 Sektionen; 191/191 globale Symbole identisch (Name/Typ/Größe/Wert/Sektion); 49 BPF-Programme + Maps mit gleichen Namen/Sektionen/Größen; `maps`-Sektion byte-identisch (3.892 B); `.text` 103.288 B byte-identisch; 1.860 Relocations semantisch identisch. Kein bit-identisches `.o`: `.strtab/.symtab` (Modul-Mangling), `.rodata`-Reihenfolge + 9 äquivalente `ld_imm64`-Addends, 4 Code- und 6 `.rel*`-Sektionen; Details im Welle-6-Bericht (extern). **Kein Kernel-Verifier-/Attach-Smoke in WSL** (kein `bpftool`/`lsm`-Zugriff) → NOT_TESTED.

## `rust/gedefense-cell-helper/src/`

| Alt (Z.) | Neu (Z.) | Inhalt |
| --- | --- | --- |
| `main.rs` (952) | `main.rs` (416) | Binary-Root, Service-Lifecycle, Signal-Handling, unveränderte Tests |
| | `cli.rs` (129) | Argumentparser/Validierung (u. a. `--max-cells`, `--check`, `--peer-uid`) |
| | `check.rs` (176) | `--check`/Capability-/Cgroup-Root-Probes |
| | `ipc.rs` (118) | `setup_listener`, Unix-Socket-Annahme, framing/SCM_RIGHTS, bounded request loop |
| | `dispatch.rs` (181) | Request-Dispatch zu Lifecycle/Sandbox/TTL/Burn |
| `sandbox.rs` (1004) | `sandbox/mod.rs` (329) | Sandbox-Plan/ öffentliche API, `start`-Anbindung |
| | `sandbox/namespaces.rs` (422) | Namespaces, pivot_root, Mounts, Credential-/Cap-Drop |
| | `sandbox/seccomp.rs` (193) | Filterprogramm/Arch-Prüfung/`no_new_privs` |
| | `sandbox/limits.rs` (96) | rlimits/TTL/INPUT/EXPORT-Grenzen |
| unverändert | `sandbox/start.rs`, `sandbox/tests.rs`, `protocol*`, `lifecycle/*`, `types/*`, `config.rs`, `export.rs`, `ipc_io.rs`, `seccomp.rs` | — |

**Evidenz:** `cargo test -p gedefense-cell-helper` 49 passed/0 failed/1 ignored (Testnamen 50 = 50); Release-Build Exit 0; Binary-SHA stabil; 11 CLI-Smoke-Fälle byte-identisch (stdout/stderr/Exitcode); `cargo fmt --check` 0; `-D warnings` bleibt wie in der Baseline rot (20 vorbestehende Lints, keine neuen) → Clippy ohne `-D` Exit 0. Root-gated Namespace-Test per sudo bestanden (Baseline + Final).

## `rust/gedefense-core/src/sysctl_broker/` (Welle 6-Nachtrag)

`sysctl_broker.rs` (852 Z.) wurde mechanisch in 7 Dateien (917 Z., max. 279 Z.) gesplittet; `main.rs`/`mod`-Deklaration, Wire-/Serde-/Fehlermeldungen und die Fassade `pub(crate) use` blieben unverändert (816 nichtleere Originalzeilen byte-identisch, 0 unmapped; 33 `pub(crate)`-Items mit gleichen Namen/Menge über Re-Exporte):

| Neu | Z. | Verantwortung |
| --- | ---: | --- |
| `sysctl_broker/mod.rs` | 25 | Modul-Doku, Deklarationen, `pub(crate) use`-Fassade |
| `sysctl_broker/profiles.rs` | 279 | Hardening-Katalog/Profile/Custom-Profile/State-Erkennung |
| `sysctl_broker/state.rs` | 201 | persistenter Dateizustand, Legacy-Migration/Reconciliation, Temp-Cleanup, `renameat2` |
| `sysctl_broker/compare_set.rs` | 130 | atomarer Compare-Set der Hardening-Datei |
| `sysctl_broker/reassert.rs` | 96 | Profil-Parsing/Boot-Reassertion |
| `sysctl_broker/sysctl.rs` | 167 | `/proc/sys`-Allowlist, Read, Compare-Set |
| `sysctl_broker/dispatch.rs` | 19 | IPC-Dispatch `SYSCTL_*`/`HARDENING_*` |

**Evidenz:** `cargo +1.97.1 test -p gedefense-common -p gedefense-core` und `check`/`clippy --all-targets` EXIT 0; Testzahlen identisch (113 + 349 passed/5 ignored + Fuzz 1+1); Clippy-Bestandswarnungen identisch (0 neue, 0 `sysctl_broker`-Warnungen); `rustfmt --check` auf die 7 Dateien 0; keine Target-Artefakte im Repo. Kein Runtime-/VM-Test nötig (reine Strukturteilung). Die Welle-6-Audit-/Format-Gates bleiben anwendbar; `scripts/audit/*` enthalten keine `sysctl_broker.rs`-Anker.

## Audit-Sync (Welle 6)

- `scripts/audit/*.sh`: `read()`-Helfer lesen bei fehlender `foo.rs` nun den ganzen Modulordner `foo/**/*.rs` (03–09); `05_rust_core_and_wire.sh` liest die Helper-Crate rekursiv, prüft die neuen Pflichtmodule (`cli/check/ipc/dispatch`, `sandbox/mod.rs`), erlaubt `libc::execve` nur im `sandbox/`-Modul und prüft die verschobenen Anchor-Signaturen (`titan_untrusted_file`, `setup_listener`).
- `scripts/audit/04_lsm_and_kernel_contracts.sh`: `titan_untrusted_file`-Anchor auf die neue mehrzeilige `pub(super)`-Signatur gezogen; `titan_path_denied`, `rest.starts_with(UNTRUSTED_ROOT_TMP)`, `titan_probe`-Kette, `titan_decide`-Aufruf bleiben gepinnt.
- Kein Anchor abgeschwächt: alle früheren Prüfungen (Map-Namen, Programme, Execve-Senke, Sandbox-Anchors) bestehen weiter; `security-audit.sh` → PASS.

## Historische Dokumente

`CHANGELOG.md`, `docs/POINT1-PHASE1-REPORT.md`, `docs/REFACTORING-V6.3.0.md`, `docs/ANTISPYWARE.md`, `docs/POINT1-TITAN-EXEC-GATE.md` u. a. nennen teils noch die alten Dateinamen; sie beschreiben frühere Stände. `ARCHITECTURE.md` wurde für die eBPF-/Helper-Dateilisten auf Modulordner aktualisiert. Neue Sicherheitsfunde/Änderungen gehören in `CHANGELOG.md`/`docs/` und diese Karte.
