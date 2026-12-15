#![cfg(test)]

use super::policy::symlink_skip_error;
use super::{
    ExecInodeCore, POOL_SERVICE_PATHS, SYSTEM_RANSOM_PATHS, SYSTEM_SERVICE_RENAME_PATHS,
};
use gedefense_common::{EXEC_INODE_ALLOW_RANSOM_FULL, EXEC_INODE_ALLOW_RANSOM_POOL_META};

#[test]
fn symlink_resolution_failure_is_an_informational_skip_only() {
    let eloop = std::io::Error::from_raw_os_error(libc::ELOOP);
    assert!(symlink_skip_error(&eloop));
    let missing = std::io::Error::from_raw_os_error(libc::ENOENT);
    assert!(!symlink_skip_error(&missing));
}

/// AP1 (2026-12-09): every panel/webserver pool path is metadata-only. It
/// must never enter the full-ransom list (entropy stays live), and it must
/// be an exact path, not a glob or a webroot prefix.
#[test]
fn panel_pool_binaries_are_rename_meta_only_and_not_webroots() {
    let panel_paths = [
        "/www/server/panel/webserver/sbin/webserver",
        "/www/server/redis/src/redis-server",
        "/www/server/memcached/bin/memcached",
        "/www/server/pure-ftpd/sbin/pure-ftpd",
        "/usr/sbin/sw-cp-serverd",
        "/usr/sbin/sw-engine",
        "/usr/lib/plesk-9.0/sw-cp-serverd",
        "/opt/plesk/php/8.0/sbin/php-fpm",
        "/usr/local/cpanel/3rdparty/php/81/sbin/php-fpm",
        "/usr/local/cpanel/3rdparty/php/86/sbin/php-fpm",
        "/opt/cpanel/ea-php80/root/usr/sbin/php-fpm",
        "/opt/cpanel/ea-php86/root/usr/sbin/php-fpm",
        "/usr/sbin/httpd",
        "/usr/local/php80/sbin/php-fpm",
        "/usr/local/php86/sbin/php-fpm",
        "/opt/keyhelp/php/8.0/sbin/php-fpm",
        "/opt/keyhelp/php/8.6/sbin/php-fpm",
        "/usr/local/lsws/bin/lswsctrl.open",
        "/usr/local/lsws/lsphp80/bin/lsphp",
        "/usr/local/lsws/lsphp86/bin/lsphp",
        "/usr/sbin/php-fpm8.0",
    ];
    for path in panel_paths {
        assert!(
            POOL_SERVICE_PATHS.contains(&path),
            "panel pool path missing from POOL_SERVICE_PATHS: {path}"
        );
        assert!(
            !SYSTEM_RANSOM_PATHS.contains(&path),
            "panel pool path must never be full-ransom exempt: {path}"
        );
    }
    let forbidden = [
        "/www/wwwroot/",
        "/var/www/vhosts/",
        "/public_html",
        "/htdocs",
    ];
    for path in POOL_SERVICE_PATHS.iter().chain(SYSTEM_RANSOM_PATHS.iter()) {
        assert!(!path.contains('*'), "pool path contains a glob: {path}");
        for root in forbidden {
            assert!(
                !path.contains(root),
                "webroot {root} must never be allowlisted: {path}"
            );
        }
    }
}

#[test]
fn systemd_infrastructure_binaries_skip_rename_storm_only() {
    for path in [
        "/usr/lib/systemd/systemd-networkd",
        "/usr/lib/systemd/systemd-udevd",
        "/usr/lib/systemd/systemd-journald",
        "/usr/lib/systemd/systemd-resolved",
        "/usr/lib/systemd/systemd-timesyncd",
    ] {
        assert!(
            SYSTEM_SERVICE_RENAME_PATHS.contains(&path),
            "missing systemd infrastructure rename exemption: {path}"
        );
        assert!(
            !SYSTEM_RANSOM_PATHS.contains(&path),
            "systemd daemon must not be fully ransom-exempt: {path}"
        );
    }
    assert!(SYSTEM_SERVICE_RENAME_PATHS.contains(&"/usr/bin/udevadm"));
    assert!(!SYSTEM_SERVICE_RENAME_PATHS.contains(&"/usr/bin/systemctl"));
}

#[test]
fn dovecot_binaries_are_full_ransom_exempt() {
    for path in [
        "/usr/sbin/dovecot",
        "/usr/lib/dovecot/imap",
        "/usr/lib/dovecot/lmtp",
        "/usr/lib/dovecot/pop3",
        "/usr/lib/dovecot/anvil",
        "/usr/lib/dovecot/config",
    ] {
        assert!(
            SYSTEM_RANSOM_PATHS.contains(&path),
            "missing FULL ransom path {path}"
        );
    }
    for path in [
        "/usr/lib/dovecot/auth",
        "/usr/lib/dovecot/log",
        "/usr/lib/dovecot/*",
    ] {
        assert!(
            !SYSTEM_RANSOM_PATHS.contains(&path),
            "unexpected generic path {path}"
        );
    }
}

/// FIND-002: general-purpose script interpreters, shells, archivers, and build
/// toolchains must NEVER receive `EXEC_INODE_ALLOW_RANSOM_FULL`.
#[test]
fn interpreters_shells_and_toolchains_never_receive_allow_ransom_full() {
    for path in [
        "/usr/bin/python3",
        "/usr/bin/python",
        "/usr/bin/node",
        "/usr/bin/git",
        "/usr/bin/tar",
        "/usr/bin/gzip",
        "/usr/bin/zstd",
        "/usr/bin/bzip2",
        "/usr/bin/xz",
        "/usr/bin/unzip",
        "/usr/bin/rsync",
        "/usr/bin/gcc",
        "/usr/bin/g++",
        "/usr/bin/clang",
        "/usr/bin/clang++",
        "/usr/bin/ld",
        "/usr/bin/ld.bfd",
        "/usr/bin/ld.gold",
        "/usr/bin/lld",
        "/usr/bin/make",
        "/usr/bin/cmake",
        "/usr/bin/ninja",
        "/usr/bin/cargo",
        "/usr/bin/rustc",
        "/usr/bin/go",
        "/usr/lib/go/bin/go",
        "/usr/local/go/bin/go",
        "/usr/bin/makepkg",
        "/bin/sh",
        "/bin/bash",
        "/usr/bin/dash",
        "/usr/bin/perl",
    ] {
        assert!(
            !SYSTEM_RANSOM_PATHS.contains(&path),
            "FIND-002: {path} must not be in SYSTEM_RANSOM_PATHS"
        );
        let flags = ExecInodeCore::default_trust_flags_for_path(path).unwrap_or(0);
        assert_eq!(
            flags & EXEC_INODE_ALLOW_RANSOM_FULL,
            0,
            "FIND-002: {path} must not receive EXEC_INODE_ALLOW_RANSOM_FULL (flags={flags})"
        );
    }
    // Maintenance tools keep metadata exemption only (entropy remains live).
    for path in ["/usr/bin/apt", "/usr/bin/apt-get", "/usr/bin/dpkg"] {
        assert_eq!(
            ExecInodeCore::default_trust_flags_for_path(path),
            Some(EXEC_INODE_ALLOW_RANSOM_POOL_META),
            "{path} must remain rename-meta only"
        );
    }
    // Narrow non-scriptable package/system tools retain ALLOW_RANSOM_FULL.
    for path in [
        "/usr/bin/dpkg-deb",
        "/usr/lib/apt/methods/http",
        "/usr/bin/pacman",
        "/usr/bin/rpm",
        "/usr/sbin/dovecot",
    ] {
        assert_eq!(
            ExecInodeCore::default_trust_flags_for_path(path),
            Some(EXEC_INODE_ALLOW_RANSOM_FULL),
            "{path} should retain narrow ALLOW_RANSOM_FULL"
        );
    }
}
