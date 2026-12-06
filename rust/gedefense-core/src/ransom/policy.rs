//! M2.2 thresholds, kprobe table and trusted-comm exemption policy for the
//! userspace ransomware sensor (limits are consumed by the queue, the freeze
//! broker and the core).

/// Pre-existing event batch bound (same shape as the malware/exec drains).
pub(crate) const MAX_RANSOM_EVENTS_PER_RESPONSE: usize = 8;
pub(crate) const MAX_RANSOM_PAYLOAD_BYTES: usize = 2048;
/// Bounded FIFO buffer between the <10 ms watcher thread and `RANSOM_EVENTS` IPC.
pub(crate) const MAX_PENDING_RANSOM_RECORDS: usize = 256;
/// Maximum sleep between ringbuf checks when no kernel wakeup fires.
pub(crate) const RANSOM_POLL_TIMEOUT_MS: i32 = 10;
/// Kernel-side kprobe symbols (see `rust/gedefense-ebpf/src/ransom.rs`).
pub(crate) const RANSOM_KPROBES: &[(&str, &str)] = &[
    ("gedefense_ransom_vfs_write", "vfs_write"),
    ("gedefense_ransom_vfs_rename", "vfs_rename"),
    ("gedefense_ransom_vfs_unlink", "vfs_unlink"),
];
/// Built-in trusted-comm exemptions (compilers, backup/sync tools, container
/// runtimes, non-Debian package managers). Each entry is a Linux task name
/// (≤15 bytes). Standard Debian/Ubuntu *maintenance* programs are deliberately
/// **not** in this list anymore (v6.3.2 AP 1): they are renamed-storm exempt
/// through [`MAINTENANCE_RENAME_COMMS`] only, so a real entropy burst stays
/// live for `apt`/`dpkg`/`logrotate` instead of being silently allowed.
pub(crate) const TRUSTED_COMMS: &[&str] = &[
    "dpkg-deb",
    "pacman",
    "pacman-conf",
    "makepkg",
    "yay",
    "paru",
    "dnf",
    "dnf5",
    "yum",
    "rpm",
    "rpmkeys",
    "zypper",
    "mkinitcpio",
    "dracut",
    "tar",
    "gzip",
    "gunzip",
    "pigz",
    "bzip2",
    "xz",
    "zstd",
    "unzstd",
    "unzip",
    "zip",
    "rsync",
    "git",
    "go",
    "gofmt",
    "compile",
    "link",
    "cgo",
    "asm",
    "cargo",
    "rustc",
    "cc1",
    "cc1plus",
    "gcc",
    "g++",
    "clang",
    "clang++",
    "ld",
    "ld.bfd",
    "ld.gold",
    "lld",
    "ar",
    "as",
    "nm",
    "strip",
    "objcopy",
    "make",
    "cmake",
    "ninja",
    "pkgconf",
    "pkg-config",
    "install",
    "python3",
    "python",
    "node",
    "npm",
    "systemd",
    "systemd-journal",
    "systemd-udevd",
    "udevadm",
    "systemd-tmpfile",
    "systemd-user-ru",
    "systemd-logind",
    "systemd-resolve",
    "systemd-timesyn",
    "systemd-network",
    "gedefense-core",
    "gedefense-contr",
    "snapd",
    "dockerd",
    "containerd",
    "runc",
    // v6.3.2 AP 1 (FIND-NEW-02): specific Dovecot task names for the FULL
    // ransom fallback when the inode gate/BTF is unavailable. Only concrete,
    // non-generic names are listed (`config`/`auth`/`log` would widen spoofing).
    // They are deliberately NOT added to POOL_SERVICE_COMMS or
    // MAINTENANCE_RENAME_COMMS: those tiers are chosen by the kernel path first,
    // and a name in two lists would silently change the entropy semantics.
    "dovecot",
    "imap",
    "lmtp",
    "pop3",
    "anvil",
];

/// Pooled web/PHP/DB service workers routinely perform rapid atomic cache
/// writes (`tempnam -> rename -> unlink`); skip `rename_storm` heuristics
/// while keeping high-entropy encryption detection (`entropy_burst`) active
/// and isolating any triggered worker without crashing its pool siblings.
pub(crate) const POOL_SERVICE_COMMS: &[&str] = &[
    "php-fpm",
    "php-fpm8.0",
    "php-fpm8.1",
    "php-fpm8.2",
    "php-fpm8.3",
    "php-fpm8.4",
    "php-fpm8.5",
    "php-fpm8.6",
    "lsphp",
    "lsphp81",
    "lsphp82",
    "lsphp83",
    "lsphp84",
    "httpd",
    "apache2",
    "nginx",
    "openlitespeed",
    "lshttpd",
    "mariadbd",
    "mysqld",
    "postgres",
    "redis-server",
    "memcached",
    "gitea",
];

/// Standard Debian/Ubuntu host-maintenance programs (package managers, the
/// dpkg maintainer-script helpers, man-db/logrotate/ldconfig/initramfs/depmod
/// and package-triggered cache rebuilds) that legitimately perform thousands of
/// renames/unlinks per second during a distribution upgrade.
///
/// v6.3.2 AP 1: they are exempt from the `rename_storm` heuristic **only**. The
/// encryption detection (`entropy_burst`) stays active for every entry here — a
/// package manager that suddenly writes high-entropy content is still frozen and
/// escalated; only the benign metadata storm is skipped. Comm is the Linux task
/// name, truncated to 15 bytes by the kernel (`apt.systemd.daily` ->
/// `apt.systemd.dai`, `unattended-upgrade` -> `unattended-upgr`, ...).
pub(crate) const MAINTENANCE_RENAME_COMMS: &[&str] = &[
    "apt",
    "apt-get",
    "apt-helper",
    "apt.systemd.dai",
    "unattended-upgr",
    "dpkg",
    "dpkg-trigger",
    "dpkg-divert",
    "dpkg-statoverri",
    "dpkg-preconfigu",
    "mandb",
    "man-db",
    "logrotate",
    "rsyslog-rotate",
    "ldconfig",
    "ldconfig.real",
    "update-alternat",
    "depmod",
    "update-initramf",
    "mkinitramfs",
    "systemd-hwdb",
    "fc-cache",
    "glib-compile-sc",
];
