// Code extracted from control package main (Welle 2B: internal/settings).
package settings

import ()

type SysctlControlDefinition struct {
	// Mask is the deterministic identity bit of one control inside a custom
	// profile name. It was uint16 while the catalogue had 11 entries; M5.1 grows
	// the catalogue to 21 controls, so the identity space is uint32 now.
	Mask   uint32
	Values map[string]string
}

var SysctlControlDefinitions = map[string]SysctlControlDefinition{
	"kernel.aslr": {Mask: 1 << 0, Values: map[string]string{
		"kernel.randomize_va_space": "2",
	}},
	"kernel.kptr": {Mask: 1 << 1, Values: map[string]string{
		"kernel.kptr_restrict": "2",
	}},
	"kernel.dmesg": {Mask: 1 << 2, Values: map[string]string{
		"kernel.dmesg_restrict": "1",
	}},
	"kernel.ptrace": {Mask: 1 << 3, Values: map[string]string{
		"kernel.yama.ptrace_scope": "2",
	}},
	"kernel.bpf": {Mask: 1 << 4, Values: map[string]string{
		"kernel.unprivileged_bpf_disabled": "1",
	}},
	// Closing the unprivileged user-namespace boundary is the one managed control that removes the
	// entry point of a whole class of local kernel exploits: without a namespace of their own,
	// unprivileged processes cannot hold CAP_NET_RAW and therefore cannot feed crafted packet
	// metadata into the host stack. It is a real trade (rootless containers and bubblewrap stop
	// working), which is why it is a switch the operator flips - never something the platform flips
	// by itself.
	"kernel.userns": {Mask: 1 << 10, Values: map[string]string{
		"kernel.unprivileged_userns_clone": "0",
	}},
	"filesystem.protected-links": {Mask: 1 << 5, Values: map[string]string{
		"fs.protected_fifos": "2", "fs.protected_regular": "2",
	}},
	"filesystem.suid-dumps": {Mask: 1 << 6, Values: map[string]string{
		"fs.suid_dumpable": "0",
	}},
	"network.syn-cookies": {Mask: 1 << 7, Values: map[string]string{
		"net.ipv4.tcp_syncookies": "1",
	}},
	"network.ipv4-redirects": {Mask: 1 << 8, Values: map[string]string{
		"net.ipv4.conf.all.accept_redirects":     "0",
		"net.ipv4.conf.default.accept_redirects": "0",
		"net.ipv4.conf.all.send_redirects":       "0",
		"net.ipv4.conf.default.send_redirects":   "0",
	}},
	"network.ipv6-redirects": {Mask: 1 << 9, Values: map[string]string{
		"net.ipv6.conf.all.accept_redirects":     "0",
		"net.ipv6.conf.default.accept_redirects": "0",
	}},
	// ---------------------------------------------------------------- M5.1
	// CIS/Lynis Level-1 sysctl catalogue. Every value below is a documented,
	// distribution-neutral default; nothing here is a hidden behaviour switch.
	// Controls are opt-in through a profile or an explicit ad-hoc selection, and
	// the transaction engine keeps preview/apply/verify/reverse semantics.
	"network.rp-filter": {Mask: 1 << 11, Values: map[string]string{
		"net.ipv4.conf.all.rp_filter": "1", "net.ipv4.conf.default.rp_filter": "1",
	}},
	"network.log-martians": {Mask: 1 << 12, Values: map[string]string{
		"net.ipv4.conf.all.log_martians": "1", "net.ipv4.conf.default.log_martians": "1",
	}},
	"network.icmp-hardening": {Mask: 1 << 13, Values: map[string]string{
		"net.ipv4.icmp_echo_ignore_broadcasts":       "1",
		"net.ipv4.icmp_ignore_bogus_error_responses": "1",
	}},
	"filesystem.protected-hardlinks": {Mask: 1 << 14, Values: map[string]string{
		"fs.protected_hardlinks": "1",
	}},
	"filesystem.protected-symlinks": {Mask: 1 << 15, Values: map[string]string{
		"fs.protected_symlinks": "1",
	}},
	"kernel.sysrq": {Mask: 1 << 16, Values: map[string]string{
		"kernel.sysrq": "0",
	}},
	"kernel.perf-event": {Mask: 1 << 17, Values: map[string]string{
		"kernel.perf_event_paranoid": "3",
	}},
	"kernel.tty-ldisc": {Mask: 1 << 18, Values: map[string]string{
		"dev.tty.ldisc_autoload": "0",
	}},
	"memory.swappiness": {Mask: 1 << 19, Values: map[string]string{
		"vm.swappiness": "10",
	}},
	// Context-dependent and deliberately NOT part of any shipped default profile:
	// disabling IPv6 breaks hosts that actually use it. An operator may select it
	// explicitly (ad-hoc control selection or a custom profile) after checking the
	// host's networking; the posture check below states the result either way.
	"network.ipv6-disable": {Mask: 1 << 20, Values: map[string]string{
		"net.ipv6.conf.all.disable_ipv6": "1", "net.ipv6.conf.default.disable_ipv6": "1",
	}},
	// ---------------------------------------------------------------- AP-4
	// V6.3.0 AP-4: io_uring syscall-bypass closure and memfd exec hardening. Both
	// controls are strictly opt-in: no shipped profile references them, because
	// both are context-dependent kernel behaviour changes.
	//
	// kernel.io_uring_disabled=1 restricts ring creation to CAP_SYS_ADMIN / the
	// io_uring_group. That is the only recommended hardening target. The value 2
	// disables io_uring entirely and breaks databases, storage stacks and
	// uring-based runtimes, so 2 is NEVER a default and never the recommendation;
	// the value domain stays selectable only by an explicit operator decision.
	"kernel.io-uring": {Mask: 1 << 22, Values: map[string]string{
		"kernel.io_uring_disabled": "1",
	}},
	// vm.memfd_noexec=2 denies executing code from executable memfds (the
	// hardened opt-in against fileless/memfd loaders). Some JIT/launcher
	// workflows that rely on memfd execution stop working, so it is opt-in.
	"vm.memfd-noexec": {Mask: 1 << 23, Values: map[string]string{
		"vm.memfd_noexec": "2",
	}},
}

// SysctlControlReservedMaskBits is the catalogue identity bit that stays
// deliberately unassigned. The AP-4 control allocation skips it: the M5.1
// regression test pins `astraeaos-custom-200000` as an invalid persistent state,
// so the audit trail of custom profile names must not silently become valid. The
// mask ceiling is therefore 0x00df_ffff (bits 0..20 + 22 + 23), not contiguous.
const SysctlControlReservedMaskBits uint32 = 1 << 21
