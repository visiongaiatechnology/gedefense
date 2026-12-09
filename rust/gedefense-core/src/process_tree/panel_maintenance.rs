//! AP2 (2026-12-09): closed hosting-panel roots and maintenance identities.
//!
//! This module is deliberately separate from the package-manager maintenance
//! chain: panel tasks are root-owned, run inside a closed panel systemd unit and
//! execute an immutable root-owned panel script/binary. The set is consulted only
//! for `XDR.RANSOM_RENAME_STORM`; entropy and memfd-exec rules never load it.

use std::{fs, os::unix::fs::MetadataExt, path::Path};

use super::maintenance::MAINTENANCE_BASH_TASK_NAME;

const MAX_PANEL_PATH_BYTES: usize = 4096;

/// Hosting-panel service units whose root-owned maintenance children may
/// legitimately rename/unlink in batches (aaPanel `BT-Task`, Plesk, cPanel,
/// DirectAdmin, HestiaCP, CyberPanel, ISPConfig, KeyHelp).
pub(crate) const PANEL_MAINTENANCE_SYSTEMD_UNITS: &[&str] = &[
    "btpanel.service",
    "psa.service",
    "sw-cp-server.service",
    "sw-engine.service",
    "cpanel.service",
    "directadmin.service",
    "hestia.service",
    "lscpd.service",
    "ispconfig.service",
    "keyhelp-server.service",
];

/// Closed panel roots. Webroots are deliberately absent and are additionally
/// rejected as path segments below.
pub(crate) const PANEL_TRUSTED_ROOTS: &[&str] = &[
    "/www/server/",
    "/usr/local/psa/",
    "/opt/psa/",
    "/usr/local/cpanel/",
    "/usr/local/directadmin/",
    "/usr/local/hestia/",
    "/usr/local/CyberCP/",
    "/usr/local/ispconfig/",
    "/opt/keyhelp/",
    "/home/clp/",
];

/// Interpreters a hosting panel may use for its own maintenance scripts.
/// `comm` is only one part of the proof; the cgroup, root euid and immutable
/// root-owned script path are hard requirements.
pub(crate) const PANEL_INTERPRETER_COMMS: &[&str] = &[
    "python3",
    "python3.10",
    "python3.11",
    "python3.12",
    "python3.13",
    "python",
    "perl",
    "sh",
    MAINTENANCE_BASH_TASK_NAME,
    "dash",
    "php",
    "php8.0",
    "php8.1",
    "php8.2",
    "php8.3",
    "php8.4",
    "php8.5",
    "php8.6",
];

/// Pure panel-root/path contract. It rejects non-clean paths and the webroot
/// segment names explicitly named in the incident policy, even when a panel root
/// such as `/home/clp/` would otherwise cover them.
pub(crate) fn panel_path_allowed(path: &str) -> bool {
    if path.is_empty() || path.len() > MAX_PANEL_PATH_BYTES || !path.starts_with('/') {
        return false;
    }
    let mut first = true;
    for segment in path.split('/') {
        if first {
            first = false;
            continue;
        }
        if segment.is_empty()
            || segment == "."
            || segment == ".."
            || matches!(
                segment,
                "wwwroot" | "public_html" | "htdocs" | "vhosts" | "web"
            )
        {
            return false;
        }
    }
    PANEL_TRUSTED_ROOTS
        .iter()
        .any(|root| path.starts_with(root))
}

/// Verifies the real path is a regular root-owned file whose whole chain below
/// `/` is symlink-free and not group/world-writable. `require_root` is exposed
/// for unit tests; production always passes `true`.
pub(super) fn panel_path_metadata_verified(path: &Path, require_root: bool) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.is_file() || (meta.mode() & 0o022) != 0 || (require_root && meta.uid() != 0) {
        return false;
    }
    super::tree::path_chain_immutable_under(Path::new("/"), path, require_root)
}

pub(super) fn panel_interpreter_comm(comm: &str) -> bool {
    PANEL_INTERPRETER_COMMS.iter().any(|name| *name == comm)
}
