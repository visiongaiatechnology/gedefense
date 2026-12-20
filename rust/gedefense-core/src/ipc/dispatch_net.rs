//! Wave 3a extraction: the network command surface (`ADD`/`DEL`/`ALLOW_*`,
//! `INGRESS_*`/`EGRESS_*`, `STYX_*` and blocklist lifecycle) formerly inline in
//! `main.rs`.

use crate::*;

impl KernelCore {
    fn insert_block_target(&mut self, target: Target) -> Result<(), BoxError> {
        match target {
            Target::V4(ip, prefix) => {
                self.v4
                    .insert(&Key::new(prefix, ip.octets()), ACTION_DROP, 0)?;
            }
            Target::V6(ip, prefix) => {
                self.v6
                    .insert(&Key::new(prefix, ip.octets()), ACTION_DROP, 0)?;
            }
        }
        self.blocked.insert(target);
        Ok(())
    }

    fn remove_block_target(&mut self, target: Target, idempotent: bool) -> Result<(), BoxError> {
        let res = match target {
            Target::V4(ip, prefix) => self.v4.remove(&Key::new(prefix, ip.octets())),
            Target::V6(ip, prefix) => self.v6.remove(&Key::new(prefix, ip.octets())),
        };
        match res {
            Ok(()) => {}
            Err(MapError::KeyNotFound) if idempotent => {}
            Err(err) => return Err(err.into()),
        }
        self.blocked.remove(&target);
        Ok(())
    }

    pub(crate) fn add(&mut self, target: &str) -> Result<(), BoxError> {
        let target = parse_target(target)?;
        self.insert_block_target(target)
    }

    pub(crate) fn del(&mut self, target: &str) -> Result<(), BoxError> {
        let target = parse_target(target)?;
        self.remove_block_target(target, false)
    }

    pub(crate) fn contain_add(&mut self, target: &str) -> Result<(), BoxError> {
        let target = parse_containment_target(target)?;
        self.insert_block_target(target)
    }

    pub(crate) fn contain_del(&mut self, target: &str) -> Result<(), BoxError> {
        let target = parse_containment_target(target)?;
        self.remove_block_target(target, true)
    }

    pub(crate) fn clear_blocklist(&mut self) -> Result<(), BoxError> {
        let targets: Vec<Target> = self.blocked.iter().copied().collect();
        let mut failures = 0usize;
        for target in targets {
            let result = match target {
                Target::V4(ip, prefix) => self.v4.remove(&Key::new(prefix, ip.octets())),
                Target::V6(ip, prefix) => self.v6.remove(&Key::new(prefix, ip.octets())),
            };
            match result {
                Ok(()) => {
                    self.blocked.remove(&target);
                }
                Err(error) => {
                    failures += 1;
                    eprintln!("kernel blocklist clear failed for {target:?}: {error}");
                }
            }
        }
        if failures == 0 {
            Ok(())
        } else {
            Err(format!("kernel blocklist clear retained {failures} entries").into())
        }
    }

    pub(crate) fn allow_add(&mut self, target: &str) -> Result<(), BoxError> {
        match parse_allowlist_target(target)? {
            Target::V4(ip, prefix) => {
                self.allow_v4.insert(&Key::new(prefix, ip.octets()), 1, 0)?;
            }
            Target::V6(ip, prefix) => {
                self.allow_v6.insert(&Key::new(prefix, ip.octets()), 1, 0)?;
            }
        }
        Ok(())
    }

    pub(crate) fn allow_del(&mut self, target: &str) -> Result<(), BoxError> {
        match parse_allowlist_target(target)? {
            Target::V4(ip, prefix) => self.allow_v4.remove(&Key::new(prefix, ip.octets()))?,
            Target::V6(ip, prefix) => self.allow_v6.remove(&Key::new(prefix, ip.octets()))?,
        }
        Ok(())
    }

    // ------------------------------------------------------------------
    // Point 3 (Phase 1) STYX command surface (§5/§7).
    //
    // Every method parses and validates the complete argument list first and
    // only then performs its single map operation, so a rejected command can
    // never leave a partial policy change behind. Deletes are idempotent.
    // ------------------------------------------------------------------

    pub(crate) fn styx_version(&self) -> Result<String, BoxError> {
        Ok(styx_flow::STYX_WIRE_VERSION.to_owned())
    }

    pub(crate) fn styx_epoch(&self) -> Result<String, BoxError> {
        Ok(self.styx_epoch_hex.clone())
    }

    pub(crate) fn styx_set_global(&mut self, args: &[&str]) -> Result<String, BoxError> {
        let request = styx_flow::parse_global_request(args)?;
        // The epoch is fixed for the process lifetime, so a global update only
        // rewrites mode/flags and keeps the kernel cache epoch valid.
        let word =
            styx_flow::encode_styx_global(self.styx_epoch as u32, request.mode, request.flags);
        self.styx_global.set(0, word, 0)?;
        Ok("applied".to_owned())
    }

    pub(crate) fn styx_mode_set(&mut self, args: &[&str]) -> Result<String, BoxError> {
        let (cgroup_id, mode, flags) = styx_flow::parse_mode_set_request(args)?;
        self.styx_mode.insert(cgroup_id, mode | flags, 0)?;
        Ok("applied".to_owned())
    }

    pub(crate) fn styx_mode_delete(&mut self, args: &[&str]) -> Result<String, BoxError> {
        let cgroup_id = styx_flow::parse_mode_del_request(args)?;
        styx_map_result(self.styx_mode.remove(&cgroup_id), false)
    }

    pub(crate) fn styx_allow(&mut self, args: &[&str], add: bool) -> Result<String, BoxError> {
        let key = styx_flow::parse_allow_request(args)?.allow_key()?;
        let result = match key {
            styx_flow::StyxAllowKey::CellV4(key, prefix) => {
                if add {
                    self.styx_cell_allow_v4.insert(&Key::new(prefix, key), 1, 0)
                } else {
                    self.styx_cell_allow_v4.remove(&Key::new(prefix, key))
                }
            }
            styx_flow::StyxAllowKey::CellV6(key, prefix) => {
                if add {
                    self.styx_cell_allow_v6.insert(&Key::new(prefix, key), 1, 0)
                } else {
                    self.styx_cell_allow_v6.remove(&Key::new(prefix, key))
                }
            }
            styx_flow::StyxAllowKey::GlobalV4(key, prefix) => {
                if add {
                    self.styx_allow_global_v4
                        .insert(&Key::new(prefix, key), 1, 0)
                } else {
                    self.styx_allow_global_v4.remove(&Key::new(prefix, key))
                }
            }
            styx_flow::StyxAllowKey::GlobalV6(key, prefix) => {
                if add {
                    self.styx_allow_global_v6
                        .insert(&Key::new(prefix, key), 1, 0)
                } else {
                    self.styx_allow_global_v6.remove(&Key::new(prefix, key))
                }
            }
        };
        styx_map_result(result, add)
    }

    pub(crate) fn styx_block(&mut self, args: &[&str], add: bool) -> Result<String, BoxError> {
        self.styx_prefix_change(args, add, false)
    }

    pub(crate) fn styx_resolver(&mut self, args: &[&str], add: bool) -> Result<String, BoxError> {
        self.styx_prefix_change(args, add, true)
    }

    pub(crate) fn styx_prefix_change(
        &mut self,
        args: &[&str],
        add: bool,
        resolver: bool,
    ) -> Result<String, BoxError> {
        let key = styx_flow::parse_prefix_request(args)?.prefix_key()?;
        let result = match (resolver, key) {
            (false, styx_flow::StyxPrefixKey::V4(key, prefix)) => {
                if add {
                    self.styx_block_v4.insert(&Key::new(prefix, key), 1, 0)
                } else {
                    self.styx_block_v4.remove(&Key::new(prefix, key))
                }
            }
            (false, styx_flow::StyxPrefixKey::V6(key, prefix)) => {
                if add {
                    self.styx_block_v6.insert(&Key::new(prefix, key), 1, 0)
                } else {
                    self.styx_block_v6.remove(&Key::new(prefix, key))
                }
            }
            (true, styx_flow::StyxPrefixKey::V4(key, prefix)) => {
                if add {
                    self.styx_resolver_v4.insert(&Key::new(prefix, key), 1, 0)
                } else {
                    self.styx_resolver_v4.remove(&Key::new(prefix, key))
                }
            }
            (true, styx_flow::StyxPrefixKey::V6(key, prefix)) => {
                if add {
                    self.styx_resolver_v6.insert(&Key::new(prefix, key), 1, 0)
                } else {
                    self.styx_resolver_v6.remove(&Key::new(prefix, key))
                }
            }
        };
        styx_map_result(result, add)
    }
}

/// Maps one STYX map write to the §5 `added`/`deleted` payload. A missing key on
/// DELETE is a success: the delete commands are idempotent by contract.
pub(crate) fn styx_map_result(result: Result<(), MapError>, add: bool) -> Result<String, BoxError> {
    match result {
        Ok(()) => Ok(if add { "added" } else { "deleted" }.to_owned()),
        Err(MapError::KeyNotFound) if !add => Ok("deleted".to_owned()),
        Err(error) => Err(error.into()),
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) enum Target {
    V4(Ipv4Addr, u32),
    V6(Ipv6Addr, u32),
}

/// Minimum indicator prefix widths (FIND-010). A feed /1 supernet covered half
/// the address space while only the literal /0 was checked; narrower prefixes are
/// refused for blocking indicators.
const MIN_V4_INDICATOR_PREFIX: u32 = 16;
const MIN_V6_INDICATOR_PREFIX: u32 = 32;

fn prefixes_overlap_v4(a: Ipv4Addr, a_bits: u32, b: Ipv4Addr, b_bits: u32) -> bool {
    let min_bits = a_bits.min(b_bits);
    let mask = if min_bits == 0 {
        0
    } else {
        u32::MAX << (32 - min_bits)
    };
    (u32::from(a) & mask) == (u32::from(b) & mask)
}

fn prefixes_overlap_v6(a: Ipv6Addr, a_bits: u32, b: Ipv6Addr, b_bits: u32) -> bool {
    let min_bits = a_bits.min(b_bits);
    let mask = if min_bits == 0 {
        0
    } else {
        u128::MAX << (128 - min_bits)
    };
    (u128::from(a) & mask) == (u128::from(b) & mask)
}

/// True when the network overlaps loopback, RFC1918, CGNAT, link-local/metadata,
/// multicast, reserved/documentation or unspecified space. Overlap (not just the
/// base address) is checked so the /1 split from the audit is refused.
fn v4_network_touches_reserved(network: Ipv4Addr, prefix: u32) -> bool {
    const RESERVED: &[(u32, u32)] = &[
        (0x0000_0000, 8),  // 0.0.0.0/8
        (0x0a00_0000, 8),  // 10/8
        (0x6440_0000, 10), // 100.64/10 CGNAT
        (0x7f00_0000, 8),  // 127/8
        (0xa9fe_0000, 16), // 169.254/16 (includes IMDS 169.254.169.254)
        (0xac10_0000, 12), // 172.16/12
        (0xc000_0000, 24), // 192.0.0/24
        (0xc0a8_0000, 16), // 192.168/16
        (0xc612_0000, 15), // 198.18/15
        (0xe000_0000, 4),  // 224/4 multicast
        (0xf000_0000, 4),  // 240/4 reserved
        (0xffff_ffff, 32), // limited broadcast
    ];
    RESERVED
        .iter()
        .any(|(base, bits)| prefixes_overlap_v4(network, prefix, Ipv4Addr::from(*base), *bits))
}

fn v6_network_touches_reserved(network: Ipv6Addr, prefix: u32) -> bool {
    let reserved: &[(Ipv6Addr, u32)] = &[
        (Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0), 128), // ::
        (Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1), 128), // ::1
        (Ipv6Addr::new(0x0064, 0xff9b, 1, 0, 0, 0, 0, 0), 48),
        (Ipv6Addr::new(0x0100, 0, 0, 0, 0, 0, 0, 0), 64),
        (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7), // ULA
        (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10), // link-local
        (Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8), // multicast
    ];
    reserved
        .iter()
        .any(|(base, bits)| prefixes_overlap_v6(network, prefix, *base, *bits))
        || network.is_unspecified()
}

fn parse_cidr_network(value: &str) -> Result<Target, BoxError> {
    let (ip, prefix) = match value.split_once('/') {
        Some((address, raw_prefix)) => (address, Some(raw_prefix.parse::<u32>()?)),
        None => (value, None),
    };
    match ip.parse::<IpAddr>()? {
        IpAddr::V4(address) => {
            let prefix = prefix.unwrap_or(32);
            if prefix == 0 || prefix > 32 {
                return Err("invalid IPv4 prefix".into());
            }
            let bits = u32::from(address);
            let mask = u32::MAX << (32 - prefix);
            let network = Ipv4Addr::from(bits & mask);
            if network.is_unspecified() {
                return Err("unspecified IPv4 network is forbidden".into());
            }
            Ok(Target::V4(network, prefix))
        }
        IpAddr::V6(address) => {
            let prefix = prefix.unwrap_or(128);
            if prefix == 0 || prefix > 128 {
                return Err("invalid IPv6 prefix".into());
            }
            let bits = u128::from(address);
            let mask = u128::MAX << (128 - prefix);
            let network = Ipv6Addr::from(bits & mask);
            if network.is_unspecified() {
                return Err("unspecified IPv6 network is forbidden".into());
            }
            if address.to_ipv4_mapped().is_some() || network.to_ipv4_mapped().is_some() {
                return Err("IPv4-mapped IPv6 indicator is not accepted".into());
            }
            Ok(Target::V6(network, prefix))
        }
    }
}

/// Parses and validates a blocking indicator target (`ADD`/`DEL`), refusing
/// broad supernets and reserved/private/loopback space (FIND-010).
pub(crate) fn parse_target(value: &str) -> Result<Target, BoxError> {
    match parse_cidr_network(value)? {
        Target::V4(network, prefix) => {
            if prefix < MIN_V4_INDICATOR_PREFIX {
                return Err("IPv4 indicator prefix is too broad (minimum /16)".into());
            }
            if v4_network_touches_reserved(network, prefix) {
                return Err("reserved/private IPv4 network is forbidden".into());
            }
            Ok(Target::V4(network, prefix))
        }
        Target::V6(network, prefix) => {
            if prefix < MIN_V6_INDICATOR_PREFIX {
                return Err("IPv6 indicator prefix is too broad (minimum /32)".into());
            }
            if v6_network_touches_reserved(network, prefix) {
                return Err("reserved/private IPv6 network is forbidden".into());
            }
            Ok(Target::V6(network, prefix))
        }
    }
}

fn v4_network_touches_never_block(network: Ipv4Addr, prefix: u32) -> bool {
    const NEVER_BLOCK: &[(u32, u32)] = &[
        (0x0000_0000, 8),  // 0.0.0.0/8
        (0x7f00_0000, 8),  // 127/8 loopback
        (0xa9fe_0000, 16), // 169.254/16 link-local / IMDS
        (0xc000_0000, 24), // 192.0.0/24 IETF protocol assignments
        (0xe000_0000, 4),  // 224/4 multicast
        (0xf000_0000, 4),  // 240/4 reserved
        (0xffff_ffff, 32), // limited broadcast
    ];
    NEVER_BLOCK
        .iter()
        .any(|(base, bits)| prefixes_overlap_v4(network, prefix, Ipv4Addr::from(*base), *bits))
}

fn v6_network_touches_never_block(network: Ipv6Addr, prefix: u32) -> bool {
    let never_block: &[(Ipv6Addr, u32)] = &[
        (Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0), 128), // ::
        (Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1), 128), // ::1 loopback
        (Ipv6Addr::new(0x0064, 0xff9b, 1, 0, 0, 0, 0, 0), 48),
        (Ipv6Addr::new(0x0100, 0, 0, 0, 0, 0, 0, 0), 64),
        (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10), // link-local
        (Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),  // multicast
    ];
    never_block
        .iter()
        .any(|(base, bits)| prefixes_overlap_v6(network, prefix, *base, *bits))
        || network.is_unspecified()
}

/// Parses and validates an operator management allowlist target (`ALLOW_ADD`/`ALLOW_DEL`).
/// Loopback and private management CIDRs are legitimate here; `/0` and unspecified space remain forbidden.
pub(crate) fn parse_allowlist_target(value: &str) -> Result<Target, BoxError> {
    parse_cidr_network(value)
}

/// Parses and validates a narrow runtime containment target (`CONTAIN_ADD`/`CONTAIN_DEL`).
/// Allows single-host/narrow-LAN internal containment (`>= /24` v4, `>= /64` v6) against
/// east-west/RFC1918 attackers while keeping infrastructure, loopback, IMDS, multicast,
/// reserved ranges and broad networks strictly forbidden.
pub(crate) fn parse_containment_target(value: &str) -> Result<Target, BoxError> {
    match parse_cidr_network(value)? {
        Target::V4(network, prefix) => {
            if prefix < 24 {
                return Err("IPv4 containment prefix is too broad (minimum /24)".into());
            }
            if v4_network_touches_never_block(network, prefix) {
                return Err("infrastructure/loopback IPv4 network is forbidden".into());
            }
            Ok(Target::V4(network, prefix))
        }
        Target::V6(network, prefix) => {
            if prefix < 64 {
                return Err("IPv6 containment prefix is too broad (minimum /64)".into());
            }
            if v6_network_touches_never_block(network, prefix) {
                return Err("infrastructure/loopback IPv6 network is forbidden".into());
            }
            Ok(Target::V6(network, prefix))
        }
    }
}

pub(crate) fn dispatch(core: &mut KernelCore, parts: &[&str]) -> Result<Option<String>, BoxError> {
    let result = match parts {
        ["EGRESS_EVENTS"] => core.take_egress_events(),
        ["INGRESS_EVENTS"] => core.take_ingress_events(),
        ["INGRESS_HEALTH"] => core.ingress_health(),
        ["STYX_VERSION"] => core.styx_version(),
        ["STYX_EPOCH"] => core.styx_epoch(),
        ["STYX_GLOBAL", args @ ..] => core.styx_set_global(args),
        ["STYX_MODE_SET", args @ ..] => core.styx_mode_set(args),
        ["STYX_MODE_DEL", args @ ..] => core.styx_mode_delete(args),
        ["STYX_ALLOW_ADD", args @ ..] => core.styx_allow(args, true),
        ["STYX_ALLOW_DEL", args @ ..] => core.styx_allow(args, false),
        ["STYX_BLOCK_ADD", args @ ..] => core.styx_block(args, true),
        ["STYX_BLOCK_DEL", args @ ..] => core.styx_block(args, false),
        ["STYX_RESOLVER_ADD", args @ ..] => core.styx_resolver(args, true),
        ["STYX_RESOLVER_DEL", args @ ..] => core.styx_resolver(args, false),
        ["STYX_FLOW_EVENTS"] => core.styx_take_flow_events(),
        ["STYX_FLOW_HEALTH"] => core.styx_flow_health(),
        ["CLEAR_BLOCKLIST"] => core.clear_blocklist().map(|_| "cleared".into()),
        ["VERIFY_EMPTY"] if core.blocked.is_empty() => Ok("empty".into()),
        ["VERIFY_EMPTY"] => Err("blocklist is not empty".into()),
        ["ADD", target] => core.add(target).map(|_| "added".into()),
        ["DEL", target] => core.del(target).map(|_| "deleted".into()),
        ["CONTAIN_ADD", target] => core.contain_add(target).map(|_| "contained".into()),
        ["CONTAIN_DEL", target] => core
            .contain_del(target)
            .map(|_| "containment deleted".into()),
        ["ALLOW_ADD", target] => core.allow_add(target).map(|_| "allowlisted".into()),
        ["ALLOW_DEL", target] => core
            .allow_del(target)
            .map(|_| "allowlist entry deleted".into()),
        _ => return Ok(None),
    };
    Ok(Some(result?))
}
