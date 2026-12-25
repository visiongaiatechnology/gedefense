//! Live sysctl allowlist and compare-set: every key is mapped to one fixed
//! `/proc/sys` path and typed value domain before the privileged core reads or
//! writes it. Moved verbatim from the former `sysctl_broker.rs` (Wave 6).

use crate::*;

pub(crate) fn sysctl_spec(key: &str) -> Option<(&'static str, &'static [&'static str])> {
    match key {
        "kernel.kptr_restrict" => Some(("/proc/sys/kernel/kptr_restrict", &["0", "1", "2"])),
        "kernel.dmesg_restrict" => Some(("/proc/sys/kernel/dmesg_restrict", &["0", "1"])),
        "kernel.randomize_va_space" => {
            Some(("/proc/sys/kernel/randomize_va_space", &["0", "1", "2"]))
        }
        "kernel.yama.ptrace_scope" => {
            Some(("/proc/sys/kernel/yama/ptrace_scope", &["0", "1", "2", "3"]))
        }
        "kernel.unprivileged_bpf_disabled" => Some((
            "/proc/sys/kernel/unprivileged_bpf_disabled",
            &["0", "1", "2"],
        )),
        // V6.3.0 AP-4: io_uring is a real capability (databases, storage, some
        // HTTP stacks). The sysctl domain is exactly 0/1/2 and the operator
        // policy stays opt-in; the shipped control-plane recommendation is 1,
        // never 2 (2 disables io_uring for everyone and breaks those products).
        "kernel.io_uring_disabled" => {
            Some(("/proc/sys/kernel/io_uring_disabled", &["0", "1", "2"]))
        }
        // V6.3.0 AP-4: memfd execute hardening (kernel 6.3+: 0/1/2). The
        // hardened recommendation is documented by the control plane; this
        // typed domain only guards the privileged compare-set path.
        "vm.memfd_noexec" => Some(("/proc/sys/vm/memfd_noexec", &["0", "1", "2"])),
        // The entry point of a local metadata-trust exploit is often an unprivileged user namespace:
        // without it a process cannot hold CAP_NET_RAW in a namespace it owns, which several kernel
        // packet-socket and netfilter classes need before they are reachable at all. The kernel
        // exposes exactly 0 or 1 here, so the domain is a typed binary.
        "kernel.unprivileged_userns_clone" => {
            Some(("/proc/sys/kernel/unprivileged_userns_clone", &["0", "1"]))
        }
        // CVE-2026-98432 reaches the IPv4 request-socket UAF through MPTCP. The mitigation
        // guard must be able to read and compare-set this knob through the privileged core,
        // exactly like the user-namespace boundary above. The kernel exposes 0 or 1.
        "net.mptcp.enabled" => Some(("/proc/sys/net/mptcp/enabled", &["0", "1"])),
        "fs.protected_fifos" => Some(("/proc/sys/fs/protected_fifos", &["0", "1", "2"])),
        "fs.protected_regular" => Some(("/proc/sys/fs/protected_regular", &["0", "1", "2"])),
        "fs.suid_dumpable" => Some(("/proc/sys/fs/suid_dumpable", &["0", "1", "2"])),
        "net.ipv4.tcp_syncookies" => Some(("/proc/sys/net/ipv4/tcp_syncookies", &["0", "1", "2"])),
        "net.ipv4.conf.all.accept_redirects" => {
            Some(("/proc/sys/net/ipv4/conf/all/accept_redirects", &["0", "1"]))
        }
        "net.ipv4.conf.default.accept_redirects" => Some((
            "/proc/sys/net/ipv4/conf/default/accept_redirects",
            &["0", "1"],
        )),
        "net.ipv4.conf.all.send_redirects" => {
            Some(("/proc/sys/net/ipv4/conf/all/send_redirects", &["0", "1"]))
        }
        "net.ipv4.conf.default.send_redirects" => Some((
            "/proc/sys/net/ipv4/conf/default/send_redirects",
            &["0", "1"],
        )),
        "net.ipv6.conf.all.accept_redirects" => {
            Some(("/proc/sys/net/ipv6/conf/all/accept_redirects", &["0", "1"]))
        }
        "net.ipv6.conf.default.accept_redirects" => Some((
            "/proc/sys/net/ipv6/conf/default/accept_redirects",
            &["0", "1"],
        )),
        // V6.2 CIS/Lynis M5.1 controls. The Go control plane ships these in its
        // hardening catalogue only after this typed core allowlist accepts the
        // exact key/path/value domain; an unlisted key must never reach a
        // privileged `/proc/sys` write.
        "net.ipv4.conf.all.rp_filter" => {
            Some(("/proc/sys/net/ipv4/conf/all/rp_filter", &["0", "1", "2"]))
        }
        "net.ipv4.conf.default.rp_filter" => Some((
            "/proc/sys/net/ipv4/conf/default/rp_filter",
            &["0", "1", "2"],
        )),
        "net.ipv4.conf.all.log_martians" => {
            Some(("/proc/sys/net/ipv4/conf/all/log_martians", &["0", "1"]))
        }
        "net.ipv4.conf.default.log_martians" => {
            Some(("/proc/sys/net/ipv4/conf/default/log_martians", &["0", "1"]))
        }
        "net.ipv4.icmp_echo_ignore_broadcasts" => Some((
            "/proc/sys/net/ipv4/icmp_echo_ignore_broadcasts",
            &["0", "1"],
        )),
        "net.ipv4.icmp_ignore_bogus_error_responses" => Some((
            "/proc/sys/net/ipv4/icmp_ignore_bogus_error_responses",
            &["0", "1"],
        )),
        "fs.protected_hardlinks" => Some(("/proc/sys/fs/protected_hardlinks", &["0", "1"])),
        "fs.protected_symlinks" => Some(("/proc/sys/fs/protected_symlinks", &["0", "1"])),
        // sysrq is a bitmask, not a boolean. Keep the documented safe masks the
        // provisioning profiles may compare-set and the distribution defaults
        // that can be read back before the first apply.
        "kernel.sysrq" => Some((
            "/proc/sys/kernel/sysrq",
            &[
                "0", "1", "2", "4", "8", "16", "32", "64", "128", "176", "244", "438",
            ],
        )),
        "kernel.perf_event_paranoid" => Some((
            "/proc/sys/kernel/perf_event_paranoid",
            // Debian/Ubuntu may expose the hardening value 4 in addition to
            // the upstream -1..=3 range; the read-back must accept what the
            // distribution actually reports before compare-set runs.
            &["-1", "0", "1", "2", "3", "4"],
        )),
        "dev.tty.ldisc_autoload" => Some(("/proc/sys/dev/tty/ldisc_autoload", &["0", "1"])),
        "vm.swappiness" => Some((
            "/proc/sys/vm/swappiness",
            &[
                "0", "1", "10", "20", "30", "40", "50", "60", "70", "80", "90", "100",
            ],
        )),
        "net.ipv6.conf.all.disable_ipv6" => {
            Some(("/proc/sys/net/ipv6/conf/all/disable_ipv6", &["0", "1"]))
        }
        "net.ipv6.conf.default.disable_ipv6" => {
            Some(("/proc/sys/net/ipv6/conf/default/disable_ipv6", &["0", "1"]))
        }
        _ => None,
    }
}

pub(crate) fn read_sysctl_value(key: &str) -> Result<String, BoxError> {
    let (path, allowed) = sysctl_spec(key).ok_or("sysctl key is not allowlisted")?;
    let value = fs::read_to_string(path)?;
    if value.len() > 32 {
        return Err("sysctl value exceeds response boundary".into());
    }
    let value = value.trim();
    if !allowed.contains(&value) {
        return Err("sysctl contains a value outside its typed domain".into());
    }
    Ok(value.to_owned())
}

pub(crate) fn compare_set_sysctl(
    key: &str,
    expected: &str,
    desired: &str,
) -> Result<String, BoxError> {
    let (path, allowed) = sysctl_spec(key).ok_or("sysctl key is not allowlisted")?;
    if !allowed.contains(&expected) || !allowed.contains(&desired) {
        return Err("sysctl value is outside its typed domain".into());
    }
    let current = read_sysctl_value(key)?;
    if current != expected {
        return Err("sysctl compare-set precondition failed".into());
    }
    let mut file = OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(path)?;
    file.write_all(desired.as_bytes())?;
    file.write_all(b"\n")?;
    file.flush()?;
    drop(file);
    let verified = read_sysctl_value(key)?;
    if verified != desired {
        return Err("sysctl post-state verification failed".into());
    }
    Ok(verified)
}
