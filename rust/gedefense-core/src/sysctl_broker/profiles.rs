//! Managed hardening profile catalogue: canonical path constants, the shipped,
//! legacy and CIS profile contents, custom profile generation and persisted
//! state recognition. Moved verbatim from the former `sysctl_broker.rs`
//! (Wave 6).

// F-04: one canonical persistence path. The product contract (BETA-TEST-PLAN,
// READMEs) names 90-vgt-gedefense.conf; read, create, replace, rollback and
// migration all derive from these constants so they can never diverge again.
pub(crate) const HARDENING_DIRECTORY: &str = "/etc/sysctl.d";
pub(crate) const HARDENING_FILE_NAME: &str = "90-vgt-gedefense.conf";
pub(crate) const HARDENING_TEMPORARY_PREFIX: &str = ".90-vgt-gedefense.conf.";
// Files written by earlier builds/attempts. They sort after the canonical file
// and would win at boot, so they are migrated or reconciled, never ignored.
pub(crate) const LEGACY_HARDENING_FILE_NAMES: &[&str] =
    &["99-zzz-vgt-gedefense.conf", "99-vgt-gedefense.conf"];
pub(crate) const RENAME_NOREPLACE: u32 = 1;
pub(crate) const RENAME_EXCHANGE: u32 = 2;

pub(crate) const HARDENING_SERVER: &str =
    "# Managed atomically by VGT GeDefense. Manual edits are rejected.\n\
fs.protected_fifos = 2\n\
fs.protected_regular = 2\n\
fs.suid_dumpable = 0\n\
kernel.dmesg_restrict = 1\n\
kernel.kptr_restrict = 2\n\
kernel.randomize_va_space = 2\n\
net.ipv4.conf.all.accept_redirects = 0\n\
net.ipv4.conf.all.log_martians = 1\n\
net.ipv4.conf.all.rp_filter = 1\n\
net.ipv4.conf.all.send_redirects = 0\n\
net.ipv4.conf.default.accept_redirects = 0\n\
net.ipv4.conf.default.log_martians = 1\n\
net.ipv4.conf.default.rp_filter = 1\n\
net.ipv4.conf.default.send_redirects = 0\n\
net.ipv4.icmp_echo_ignore_broadcasts = 1\n\
net.ipv4.icmp_ignore_bogus_error_responses = 1\n\
net.ipv4.tcp_syncookies = 1\n\
net.ipv6.conf.all.accept_redirects = 0\n\
net.ipv6.conf.default.accept_redirects = 0\n";

pub(crate) const HARDENING_ASTRAEAOS: &str =
    "# Managed atomically by VGT GeDefense. Manual edits are rejected.\n\
fs.protected_fifos = 2\n\
fs.protected_regular = 2\n\
fs.suid_dumpable = 0\n\
kernel.dmesg_restrict = 1\n\
kernel.kptr_restrict = 2\n\
kernel.randomize_va_space = 2\n\
kernel.unprivileged_bpf_disabled = 1\n\
kernel.yama.ptrace_scope = 2\n\
net.ipv4.conf.all.accept_redirects = 0\n\
net.ipv4.conf.all.log_martians = 1\n\
net.ipv4.conf.all.rp_filter = 1\n\
net.ipv4.conf.all.send_redirects = 0\n\
net.ipv4.conf.default.accept_redirects = 0\n\
net.ipv4.conf.default.log_martians = 1\n\
net.ipv4.conf.default.rp_filter = 1\n\
net.ipv4.conf.default.send_redirects = 0\n\
net.ipv4.icmp_echo_ignore_broadcasts = 1\n\
net.ipv4.icmp_ignore_bogus_error_responses = 1\n\
net.ipv4.tcp_syncookies = 1\n\
net.ipv6.conf.all.accept_redirects = 0\n\
net.ipv6.conf.default.accept_redirects = 0\n\
dev.tty.ldisc_autoload = 0\n\
vm.swappiness = 10\n";

// 6.1.x persisted-profile compatibility. Upgrades must keep recognizing the
// file written by the previous release so the first 6.2.0 HARDENING_GET does
// not fail closed; the next apply rewrites the canonical 6.2 content above.
pub(crate) const LEGACY_HARDENING_SERVER: &str =
    "# Managed atomically by VGT GeDefense. Manual edits are rejected.\n\
fs.protected_fifos = 2\n\
fs.protected_regular = 2\n\
fs.suid_dumpable = 0\n\
kernel.dmesg_restrict = 1\n\
kernel.kptr_restrict = 2\n\
kernel.randomize_va_space = 2\n\
net.ipv4.conf.all.accept_redirects = 0\n\
net.ipv4.conf.all.send_redirects = 0\n\
net.ipv4.conf.default.accept_redirects = 0\n\
net.ipv4.conf.default.send_redirects = 0\n\
net.ipv4.tcp_syncookies = 1\n\
net.ipv6.conf.all.accept_redirects = 0\n\
net.ipv6.conf.default.accept_redirects = 0\n";
pub(crate) const LEGACY_HARDENING_ASTRAEAOS: &str =
    "# Managed atomically by VGT GeDefense. Manual edits are rejected.\n\
fs.protected_fifos = 2\n\
fs.protected_regular = 2\n\
fs.suid_dumpable = 0\n\
kernel.dmesg_restrict = 1\n\
kernel.kptr_restrict = 2\n\
kernel.randomize_va_space = 2\n\
kernel.unprivileged_bpf_disabled = 1\n\
kernel.yama.ptrace_scope = 2\n\
net.ipv4.conf.all.accept_redirects = 0\n\
net.ipv4.conf.all.send_redirects = 0\n\
net.ipv4.conf.default.accept_redirects = 0\n\
net.ipv4.conf.default.send_redirects = 0\n\
net.ipv4.tcp_syncookies = 1\n\
net.ipv6.conf.all.accept_redirects = 0\n\
net.ipv6.conf.default.accept_redirects = 0\n";

/// Complete CIS/Lynis Level-1 profile (M5.1, 6.2.0). It is intentionally
/// opt-in and matches the control set of `astraeaos-cis-l1` in the Go
/// `hardening_sysctl.go` catalogue, including the new CIS keys.
pub(crate) const HARDENING_CIS_L1: &str =
    "# Managed atomically by VGT GeDefense. Manual edits are rejected.\n\
dev.tty.ldisc_autoload = 0\n\
fs.protected_fifos = 2\n\
fs.protected_hardlinks = 1\n\
fs.protected_regular = 2\n\
fs.protected_symlinks = 1\n\
fs.suid_dumpable = 0\n\
kernel.dmesg_restrict = 1\n\
kernel.kptr_restrict = 2\n\
kernel.perf_event_paranoid = 3\n\
kernel.randomize_va_space = 2\n\
kernel.sysrq = 0\n\
kernel.unprivileged_bpf_disabled = 1\n\
kernel.yama.ptrace_scope = 2\n\
net.ipv4.conf.all.accept_redirects = 0\n\
net.ipv4.conf.all.log_martians = 1\n\
net.ipv4.conf.all.rp_filter = 1\n\
net.ipv4.conf.all.send_redirects = 0\n\
net.ipv4.conf.default.accept_redirects = 0\n\
net.ipv4.conf.default.log_martians = 1\n\
net.ipv4.conf.default.rp_filter = 1\n\
net.ipv4.conf.default.send_redirects = 0\n\
net.ipv4.icmp_echo_ignore_broadcasts = 1\n\
net.ipv4.icmp_ignore_bogus_error_responses = 1\n\
net.ipv4.tcp_syncookies = 1\n\
net.ipv6.conf.all.accept_redirects = 0\n\
net.ipv6.conf.default.accept_redirects = 0\n";

/// M5.1 grew the custom identity space from 10 to 21 control bits; V6.3.0 AP-4
/// adds the opt-in `kernel.io_uring_disabled` (bit 22) and `vm.memfd_noexec`
/// (bit 23) controls. Bit 21 stays intentionally unassigned so the existing
/// `astraeaos-custom-200000` negative test keeps holding. The Go catalogue uses
/// the same maximum (`0x00df_ffff`); an unknown high bit must be rejected rather
/// than silently ignored.
pub(crate) const HARDENING_CUSTOM_MASK: u32 = 0x00df_ffff;

pub(crate) fn hardening_content(profile: &str) -> Option<String> {
    match profile {
        "linux-server-balanced" => Some(HARDENING_SERVER.to_owned()),
        "astraeaos-workstation-strict" => Some(HARDENING_ASTRAEAOS.to_owned()),
        "astraeaos-cis-l1" => Some(HARDENING_CIS_L1.to_owned()),
        _ => custom_hardening_content(profile),
    }
}

pub(crate) fn custom_hardening_content(profile: &str) -> Option<String> {
    let encoded = profile.strip_prefix("astraeaos-custom-")?;
    // Go emits `%04x`, therefore a 21-bit mask has four to six hex digits
    // (`0001` … `1fffff`). Anything shorter/longer is not a Go-produced
    // profile and must not reach a persistent sysctl file.
    if !(4..=6).contains(&encoded.len()) || !encoded.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mask = u32::from_str_radix(encoded, 16).ok()?;
    if mask == 0 || mask & !HARDENING_CUSTOM_MASK != 0 {
        return None;
    }
    let mut content = format!(
        "# Managed atomically by VGT GeDefense. Manual edits are rejected.\n# Profile: {profile}\n"
    );
    let controls: &[(u32, &[(&str, &str)])] = &[
        (1 << 0, &[("kernel.randomize_va_space", "2")]),
        (1 << 1, &[("kernel.kptr_restrict", "2")]),
        (1 << 2, &[("kernel.dmesg_restrict", "1")]),
        (1 << 3, &[("kernel.yama.ptrace_scope", "2")]),
        (1 << 4, &[("kernel.unprivileged_bpf_disabled", "1")]),
        (
            1 << 5,
            &[("fs.protected_fifos", "2"), ("fs.protected_regular", "2")],
        ),
        (1 << 6, &[("fs.suid_dumpable", "0")]),
        (1 << 7, &[("net.ipv4.tcp_syncookies", "1")]),
        (
            1 << 8,
            &[
                ("net.ipv4.conf.all.accept_redirects", "0"),
                ("net.ipv4.conf.all.send_redirects", "0"),
                ("net.ipv4.conf.default.accept_redirects", "0"),
                ("net.ipv4.conf.default.send_redirects", "0"),
            ],
        ),
        (
            1 << 9,
            &[
                ("net.ipv6.conf.all.accept_redirects", "0"),
                ("net.ipv6.conf.default.accept_redirects", "0"),
            ],
        ),
        (1 << 10, &[("kernel.unprivileged_userns_clone", "0")]),
        (
            1 << 11,
            &[
                ("net.ipv4.conf.all.rp_filter", "1"),
                ("net.ipv4.conf.default.rp_filter", "1"),
            ],
        ),
        (
            1 << 12,
            &[
                ("net.ipv4.conf.all.log_martians", "1"),
                ("net.ipv4.conf.default.log_martians", "1"),
            ],
        ),
        (
            1 << 13,
            &[
                ("net.ipv4.icmp_echo_ignore_broadcasts", "1"),
                ("net.ipv4.icmp_ignore_bogus_error_responses", "1"),
            ],
        ),
        (1 << 14, &[("fs.protected_hardlinks", "1")]),
        (1 << 15, &[("fs.protected_symlinks", "1")]),
        (1 << 16, &[("kernel.sysrq", "0")]),
        (1 << 17, &[("kernel.perf_event_paranoid", "3")]),
        (1 << 18, &[("dev.tty.ldisc_autoload", "0")]),
        (1 << 19, &[("vm.swappiness", "10")]),
        (
            1 << 20,
            &[
                ("net.ipv6.conf.all.disable_ipv6", "1"),
                ("net.ipv6.conf.default.disable_ipv6", "1"),
            ],
        ),
        // V6.3.0 AP-4: opt-in io_uring/memfd hardening. These controls are never
        // part of a shipped profile and never selected automatically; the
        // operator must opt in. `kernel.io_uring_disabled = 1` keeps io_uring
        // available to a dedicated group instead of breaking databases/storage
        // with the global value 2.
        (1 << 22, &[("kernel.io_uring_disabled", "1")]),
        (1 << 23, &[("vm.memfd_noexec", "2")]),
    ];
    let mut values = Vec::new();
    for (bit, entries) in controls {
        if mask & bit != 0 {
            values.extend_from_slice(entries);
        }
    }
    values.sort_unstable_by_key(|(key, _)| *key);
    for (key, value) in values {
        content.push_str(key);
        content.push_str(" = ");
        content.push_str(value);
        content.push('\n');
    }
    Some(content)
}

pub(crate) fn recognized_hardening_state(content: &str) -> Option<String> {
    // 6.1.x files stay recognized for upgrade; the next apply writes the new
    // canonical content and extends the persistent policy with M5.1 controls.
    if content == LEGACY_HARDENING_SERVER {
        return Some("linux-server-balanced".to_owned());
    }
    if content == LEGACY_HARDENING_ASTRAEAOS {
        return Some("astraeaos-workstation-strict".to_owned());
    }
    for profile in [
        "linux-server-balanced",
        "astraeaos-workstation-strict",
        "astraeaos-cis-l1",
    ] {
        if hardening_content(profile).as_deref() == Some(content) {
            return Some(profile.to_owned());
        }
    }
    let profile = content
        .lines()
        .find_map(|line| line.strip_prefix("# Profile: "))?;
    if hardening_content(profile).as_deref() == Some(content) {
        return Some(profile.to_owned());
    }
    None
}
