//! Wave 3a extraction: the allowlisted sysctl broker and the managed hardening
//! profile (`SYSCTL_GET`/`SYSCTL_SET`/`HARDENING_GET`/`HARDENING_SET` handling)
//! formerly inline in `main.rs`.
//!
//! Wave 6 (structure-only): the former `sysctl_broker.rs` is split by
//! responsibility. Item names, visibility, bodies, error strings and the
//! `sysctl_broker::*` surface seen by the rest of the crate are unchanged.
//! `profiles` owns the allowlisted catalog and profile content, `state` the
//! persisted-file state and migration, `compare_set` the atomic file update,
//! `reassert` the boot-time pass, `sysctl` the live `/proc/sys` broker and
//! `dispatch` the IPC command routing.

mod compare_set;
mod dispatch;
mod profiles;
mod reassert;
mod state;
mod sysctl;

pub(crate) use compare_set::*;
pub(crate) use dispatch::*;
pub(crate) use profiles::*;
pub(crate) use reassert::*;
pub(crate) use state::*;
pub(crate) use sysctl::*;
