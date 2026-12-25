//! Kernel-side XDR behavioral tracepoints & probe emitters:
//! - `gedefense_sys_enter_execve`: captures bounded `filename` + `argv` into
//!   `EXEC_ARGV_EVENTS` using per-CPU scratch memory so short-lived subshells
//!   retain full command-line context even if they exit before `/proc` polling.
//! - `gedefense_sys_enter_ptrace`: emits `KernelProbeEvent` for `ptrace`
//!   attach/seize/memory-access calls.
//! - `gedefense_openat_cred_probe`: pre-DAC telemetry on `/etc/shadow`,
//!   `/etc/gshadow` and `/etc/vgt/gedefense/secrets/` for untrusted tasks.
//! - `gedefense_symlinkat_sensitive`: detects symlink creation over sensitive
//!   credential/config paths.
//!
//! Welle 6 split of the former monolithic `xdr_kernel.rs`:
//! - `exec`: `gedefense_sys_enter_execve`/`gedefense_sys_enter_execveat` argv
//!   capture + `flush_pending_exec_argv`,
//! - `cred`: credential/honey pre-DAC `openat`/`openat2` probes, symlink probes
//!   and the cold-path `getname_flags` kretprobe,
//! - `ring`: the seven maps, drop counters and the shared `emit_kernel_probe`.
//! `gedefense_sys_enter_ptrace` stays in this root. Program/map names,
//! tracepoint sections, map ABI and wire layouts are unchanged.

use aya_ebpf::{macros::tracepoint, programs::TracePointContext};
use gedefense_common::{KERNEL_PROBE_ACTION_AUDIT, KERNEL_PROBE_KIND_PTRACE};

mod cred;
mod exec;
mod ring;

pub(crate) use exec::flush_pending_exec_argv;
pub(crate) use ring::emit_kernel_probe;

const EXEC_SLOT_FILENAME_END: usize = 64;
const EXEC_SLOT_ARG1_END: usize = 128;
const EXEC_SLOT_ARG2_END: usize = 320;
const EXEC_SLOT_ARG3_END: usize = 384;
const EXEC_SLOT_ARG4_END: usize = 448;
const PATH_PROBE_BYTES: usize = 64;

const PTRACE_TRACEME: u64 = 0;
const PTRACE_PEEKTEXT: u64 = 1;
const PTRACE_PEEKDATA: u64 = 2;
const PTRACE_POKETEXT: u64 = 4;
const PTRACE_POKEDATA: u64 = 5;
const PTRACE_ATTACH: u64 = 16;
const PTRACE_SEIZE: u64 = 0x4206;

const COLD_PATH_CRED_OPENAT: u8 = 1;
const COLD_PATH_SYMLINK: u8 = 2;
const COLD_EXEC_FILENAME: u8 = 3;

#[inline(always)]
fn comm_trimmed_len(comm: &[u8; 16]) -> usize {
    let mut len = 0usize;
    while len < 16 {
        let Some(&b) = comm.get(len) else {
            break;
        };
        if b == 0 {
            break;
        }
        len += 1;
    }
    len
}

#[inline(always)]
fn normalize_comm(raw: [u8; 16]) -> [u8; 16] {
    let mut out = raw;
    if comm_trimmed_len(&out) == 16 {
        out[15] = 0;
    }
    out
}

#[tracepoint]
pub fn gedefense_sys_enter_ptrace(ctx: TracePointContext) -> u32 {
    let _ = try_sys_enter_ptrace(&ctx);
    0
}

#[inline(always)]
fn try_sys_enter_ptrace(ctx: &TracePointContext) -> Option<()> {
    let req: u64 = unsafe { ctx.read_at(16).ok()? };
    if !matches!(
        req,
        PTRACE_TRACEME
            | PTRACE_PEEKTEXT
            | PTRACE_PEEKDATA
            | PTRACE_POKETEXT
            | PTRACE_POKEDATA
            | PTRACE_ATTACH
            | PTRACE_SEIZE
    ) {
        return None;
    }
    let target_pid: u64 = unsafe { ctx.read_at(24).ok()? };
    emit_kernel_probe(
        KERNEL_PROBE_KIND_PTRACE,
        KERNEL_PROBE_ACTION_AUDIT,
        target_pid as u32,
        req as u32,
        b"ptrace",
    );
    Some(())
}
