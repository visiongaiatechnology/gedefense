//! AP 6.4 fail-closed pin self-healing tests with an injected I/O adapter.
//! No real bpffs, kernel pin or privileged syscall is required.

use super::*;
use std::collections::HashMap;

struct MockHealIo {
    prepare_ok: bool,
    targets: HashMap<PathBuf, HealTarget>,
    identities: HashMap<PathBuf, (u64, u64)>,
    pin_ok: bool,
    /// False simulates a map whose initial `load()` clone/pin failed and no
    /// retained handle exists; heal must then stay honestly Missing.
    has_retained_handle: bool,
    pub pin_calls: usize,
    pub pin_names: Vec<&'static str>,
}

impl MockHealIo {
    fn new() -> Self {
        Self {
            prepare_ok: true,
            targets: HashMap::new(),
            identities: HashMap::new(),
            pin_ok: true,
            has_retained_handle: true,
            pin_calls: 0,
            pin_names: Vec::new(),
        }
    }
}

impl HealIo for MockHealIo {
    fn prepare_root(&mut self, _root: &Path) -> Result<(), u32> {
        if self.prepare_ok {
            Ok(())
        } else {
            Err(CODE_PIN_ROOT_CREATE)
        }
    }

    fn target(&self, path: &Path) -> HealTarget {
        self.targets
            .get(path)
            .copied()
            .unwrap_or(HealTarget::Missing)
    }

    fn pin_to(&mut self, name: &'static str, _path: &Path) -> Result<(), u32> {
        self.pin_calls += 1;
        self.pin_names.push(name);
        if self.pin_ok {
            Ok(())
        } else {
            Err(CODE_PIN_FAILED)
        }
    }

    fn identity(&mut self, path: &Path) -> Result<(u64, u64), u32> {
        self.identities
            .get(path)
            .copied()
            .ok_or(CODE_PIN_STAT_FAILED)
    }
}

fn entry(name: &'static str, dev: u64, ino: u64, state: PinState) -> PinEntry {
    PinEntry {
        name,
        path: PathBuf::from("/sys/fs/bpf/gedefense-test").join(name),
        dev,
        ino,
        state,
    }
}

fn heal_core() -> SelfDefenseCore {
    let mut core = SelfDefenseCore::empty();
    core.enabled = true;
    core.pin_root = Some(PathBuf::from("/sys/fs/bpf/gedefense-test"));
    core
}

fn drain_kinds(core: &mut SelfDefenseCore) -> Vec<u8> {
    let mut kinds = Vec::new();
    for _ in 0..MAX_EVENTS_PER_REPLY * 2 {
        let payload = core.take_events().expect("drain");
        if payload == "empty" {
            break;
        }
        let (_, records) = payload.split_once('|').expect("separator");
        for record in records.split(',').filter(|record| !record.is_empty()) {
            let fields: Vec<&str> = record.split(':').collect();
            kinds.push(fields[1].parse::<u8>().expect("kind"));
        }
    }
    kinds
}

#[test]
fn missing_pin_emits_missing_then_restores_identity() {
    let mut core = heal_core();
    core.pins_usable = true;
    let path = PathBuf::from("/sys/fs/bpf/gedefense-test/EXEC_EVENTS");
    core.manifest
        .push(entry("EXEC_EVENTS", 7, 11, PinState::Healthy));
    let mut io = MockHealIo::new();
    io.targets.insert(path.clone(), HealTarget::Missing);
    io.identities.insert(path.clone(), (9, 42));
    core.poll_pins_with_io(1_000, &mut io);
    assert_eq!(io.pin_calls, 1, "missing pin must be re-pinned once");
    assert_eq!(io.pin_names, vec!["EXEC_EVENTS"]);
    assert_eq!(core.manifest[0].state, PinState::Healthy);
    assert_eq!((core.manifest[0].dev, core.manifest[0].ino), (9, 42));
    // Current status counts are healed, while the event history below remains.
    assert_eq!(core.current_pin_counts(), (0, 0));
    assert!(core.status().contains("missing=0"));
    let kinds = drain_kinds(&mut core);
    assert_eq!(
        kinds,
        vec![KIND_PIN_MISSING, KIND_PIN_RESTORED],
        "degradation evidence must precede the restore record"
    );
    assert!(core.pins_usable);
}

#[test]
fn replaced_node_is_never_deleted_overpinned_or_adopted() {
    let mut core = heal_core();
    let path = PathBuf::from("/sys/fs/bpf/gedefense-test/EXEC_EVENTS");
    core.manifest
        .push(entry("EXEC_EVENTS", 0, 0, PinState::Missing));
    let mut io = MockHealIo::new();
    io.targets.insert(path, HealTarget::NotRegular);
    core.heal_with_io(5_000, &mut io);
    assert_eq!(io.pin_calls, 0, "a replaced node must never be re-pinned");
    assert_eq!(core.manifest[0].state, PinState::Replaced);
    assert_eq!(core.current_pin_counts().1, 1);
    assert!(core.status().contains("replaced=1"));
    assert!(core.status().contains("missing=0"));
    assert_eq!(drain_kinds(&mut core), vec![KIND_PIN_REPLACED]);
}

#[test]
fn foreign_regular_inode_is_replaced_not_healed() {
    let mut core = heal_core();
    let path = PathBuf::from("/sys/fs/bpf/gedefense-test/EXEC_EVENTS");
    core.manifest
        .push(entry("EXEC_EVENTS", 7, 11, PinState::Missing));
    let mut io = MockHealIo::new();
    io.targets.insert(path.clone(), HealTarget::Regular);
    io.identities.insert(path, (8, 12));
    core.heal_with_io(6_000, &mut io);
    assert_eq!(io.pin_calls, 0);
    assert_eq!(core.manifest[0].state, PinState::Replaced);
    assert_eq!(drain_kinds(&mut core), vec![KIND_PIN_REPLACED]);
}

#[test]
fn regular_pin_without_manifest_identity_is_adopted_once() {
    let mut core = heal_core();
    let path = PathBuf::from("/sys/fs/bpf/gedefense-test/EXEC_EVENTS");
    core.manifest
        .push(entry("EXEC_EVENTS", 0, 0, PinState::Missing));
    let mut io = MockHealIo::new();
    io.targets.insert(path.clone(), HealTarget::Regular);
    io.identities.insert(path, (3, 99));
    core.heal_with_io(7_000, &mut io);
    assert_eq!(
        io.pin_calls, 0,
        "adoption must not over-pin an existing regular node"
    );
    assert_eq!(core.manifest[0].state, PinState::Healthy);
    assert_eq!((core.manifest[0].dev, core.manifest[0].ino), (3, 99));
    assert!(core.pins_usable);
    assert_eq!(core.map_pin_state, MapPinState::Adopted);
    assert_eq!(drain_kinds(&mut core), vec![KIND_PIN_RESTORED]);
}

#[test]
fn cooldown_prevents_a_second_heal_within_the_window() {
    let mut core = heal_core();
    let path = PathBuf::from("/sys/fs/bpf/gedefense-test/EXEC_EVENTS");
    core.manifest
        .push(entry("EXEC_EVENTS", 7, 11, PinState::Missing));
    let mut io = MockHealIo::new();
    io.targets.insert(path, HealTarget::Missing);
    io.pin_ok = false;
    core.heal_with_io(10_000, &mut io);
    assert_eq!(io.pin_calls, 1);
    core.heal_with_io(10_000 + PIN_HEAL_COOLDOWN_MS - 1, &mut io);
    assert_eq!(io.pin_calls, 1, "heal must respect the cooldown window");
    core.heal_with_io(10_000 + PIN_HEAL_COOLDOWN_MS, &mut io);
    assert_eq!(
        io.pin_calls, 2,
        "cooldown expiry allows the next bounded attempt"
    );
}

#[test]
fn initial_unusable_root_heals_to_usable_after_root_and_pin_success() {
    let mut core = heal_core();
    core.pins_usable = false;
    let path = PathBuf::from("/sys/fs/bpf/gedefense-test/EXEC_EVENTS");
    core.manifest
        .push(entry("EXEC_EVENTS", 0, 0, PinState::Missing));
    let mut io = MockHealIo::new();
    io.targets.insert(path.clone(), HealTarget::Missing);
    io.identities.insert(path, (4, 44));
    core.heal_with_io(20_000, &mut io);
    assert!(
        core.pins_usable,
        "a fully restored manifest must become usable"
    );
    assert_eq!(core.map_pin_state, MapPinState::Adopted);
    assert_eq!(drain_kinds(&mut core), vec![KIND_PIN_RESTORED]);
}

#[test]
fn root_preparation_failure_blocks_all_pin_attempts() {
    let mut core = heal_core();
    core.manifest
        .push(entry("EXEC_EVENTS", 0, 0, PinState::Missing));
    let mut io = MockHealIo::new();
    io.prepare_ok = false;
    core.heal_with_io(30_000, &mut io);
    assert_eq!(io.pin_calls, 0);
    assert!(!core.pins_usable);
    assert_eq!(core.manifest[0].state, PinState::Missing);
}

#[test]
fn initially_failed_pin_heals_via_retained_handle_after_cooldown() {
    // `load()` failed for this map (transient root error): evidence event exists,
    // manifest entry is Missing without identity, but a retained handle is kept.
    let mut core = heal_core();
    core.pins_usable = false;
    let path = PathBuf::from("/sys/fs/bpf/gedefense-test/EXEC_EVENTS");
    core.manifest
        .push(entry("EXEC_EVENTS", 0, 0, PinState::Missing));
    core.push_event(1_000, KIND_BPFFS_UNAVAILABLE, CODE_PIN_FAILED, b"pin-none");
    let mut io = MockHealIo::new();
    io.targets.insert(path.clone(), HealTarget::Missing);
    io.identities.insert(path, (5, 55));
    io.pin_ok = false; // the first heal attempt still fails (root not usable yet)
    core.heal_with_io(2_000, &mut io);
    assert_eq!(io.pin_calls, 1);
    assert!(!core.pins_usable);
    assert_eq!(core.manifest[0].state, PinState::Missing);
    // The retained aya handle makes a later, cooldown-limited heal possible.
    io.pin_ok = true;
    core.heal_with_io(2_000 + PIN_HEAL_COOLDOWN_MS, &mut io);
    assert_eq!(io.pin_calls, 2);
    assert_eq!(core.manifest[0].state, PinState::Healthy);
    assert_eq!((core.manifest[0].dev, core.manifest[0].ino), (5, 55));
    assert!(core.pins_usable);
    assert_eq!(core.map_pin_state, MapPinState::Adopted);
    let kinds = drain_kinds(&mut core);
    assert_eq!(
        kinds,
        vec![KIND_BPFFS_UNAVAILABLE, KIND_PIN_RESTORED],
        "initial degradation evidence must survive before the later restore"
    );
}

#[test]
fn failed_pin_without_retained_handle_stays_honestly_missing() {
    let mut core = heal_core();
    core.pins_usable = false;
    let path = PathBuf::from("/sys/fs/bpf/gedefense-test/EXEC_EVENTS");
    core.manifest
        .push(entry("EXEC_EVENTS", 0, 0, PinState::Missing));
    let mut io = MockHealIo::new();
    io.has_retained_handle = false;
    io.targets.insert(path, HealTarget::Missing);
    core.heal_with_io(3_000, &mut io);
    assert!(io.pin_calls >= 1, "heal must attempt honestly");
    assert_eq!(core.manifest[0].state, PinState::Missing);
    assert!(!core.pins_usable);
    assert_eq!(
        drain_kinds(&mut core),
        Vec::<u8>::new(),
        "no fake restore event"
    );
    assert!(io.pin_names == vec!["EXEC_EVENTS"]);
}

#[test]
fn boot_mount_race_heals_all_registered_missing_pins_once_root_becomes_valid() {
    // Simulates SelfDefenseCore::load() when prepare_pin_root() fails: every
    // available critical map has a retained handle and a Missing manifest entry
    // without identity; no pin was attempted. poll() heals once the bpffs root
    // becomes valid.
    let mut core = heal_core();
    core.pins_usable = false;
    let names: [&'static str; 3] = ["EXEC_EVENTS", "EGRESS_EVENTS", "RING_EVENTS"];
    let mut io = MockHealIo::new();
    for name in names {
        let path = PathBuf::from("/sys/fs/bpf/gedefense-test").join(name);
        core.manifest.push(entry(name, 0, 0, PinState::Missing));
        io.targets.insert(path.clone(), HealTarget::Missing);
        io.identities.insert(path, (12, 34));
    }
    core.push_event(
        500,
        KIND_BPFFS_UNAVAILABLE,
        CODE_PIN_ROOT_NOT_BPFFS,
        b"bpffs",
    );
    assert_eq!(core.current_pin_counts(), (3, 0));
    assert!(core.status().contains("missing=3"));
    // Root is still not usable: no pin attempt, entries stay honestly Missing.
    io.prepare_ok = false;
    core.heal_with_io(1_000, &mut io);
    assert_eq!(io.pin_calls, 0);
    assert_eq!(core.current_pin_counts(), (3, 0));
    assert!(!core.pins_usable);
    // Root becomes valid after the boot mount race; the cooldown allows the
    // next bounded heal pass which pins all retained handles.
    io.prepare_ok = true;
    core.heal_with_io(1_000 + PIN_HEAL_COOLDOWN_MS, &mut io);
    assert_eq!(io.pin_calls, 3, "all registered pins must be healed");
    assert_eq!(core.current_pin_counts(), (0, 0));
    assert!(core.pins_usable);
    assert_eq!(core.map_pin_state, MapPinState::Adopted);
    assert!(core.map_pin_ping_suffix().contains("map_pins=adopted"));
    assert!(!core.map_pin_ping_suffix().contains("unavailable"));
    let kinds = drain_kinds(&mut core);
    assert_eq!(kinds.first().copied(), Some(KIND_BPFFS_UNAVAILABLE));
    assert_eq!(
        kinds
            .iter()
            .filter(|kind| **kind == KIND_PIN_RESTORED)
            .count(),
        3
    );
}
