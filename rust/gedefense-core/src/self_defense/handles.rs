//! Independent retained map handles for every available critical map.
//!
//! The live core keeps the aya `Ebpf` object and gives individual maps away to
//! feature modules (`take_map`), so `SelfDefenseCore` cannot borrow `Ebpf` later.
//! For pin self-healing it therefore needs its own handle per critical map, even
//! for maps whose pin failed during `load()`.
//!
//! The handle is duplicated safely: `MapData::fd()` exposes `&MapFd` (which
//! implements `AsFd`), `BorrowedFd::try_clone_to_owned()` duplicates the fd and
//! `MapData::from_fd(OwnedFd)` builds a second, independent aya handle from that
//! duplicate. No `unsafe`, no raw-fd construction, no new dependency.

use super::*;
use aya::maps::{Map, MapData};
use std::os::fd::AsFd;

/// Duplicates one aya map handle into an independent `MapData` handle.
///
/// The duplicate is usable for `pin()` later even if the original `Ebpf` owner
/// or a feature module drops its handle, and even if the current pin file is
/// missing (the initial-failure healing case).
pub(super) fn clone_map_handle(map: &Map) -> Result<MapData, u32> {
    let data = map_data(map);
    let owned = data
        .fd()
        .as_fd()
        .try_clone_to_owned()
        .map_err(|_| CODE_PIN_FAILED)?;
    MapData::from_fd(owned).map_err(|_| CODE_PIN_FAILED)
}

/// Exhaustive `Map` enum -> `MapData` accessor.
///
/// aya deliberately keeps the typed enum opaque, so this is the smallest clean
/// bridge to the shared `MapData` (all variants wrap the same struct). A new aya
/// map type makes this match fail to compile instead of silently skipping a
/// handle.
fn map_data(map: &Map) -> &MapData {
    match map {
        Map::Array(data)
        | Map::ArrayOfMaps(data)
        | Map::BloomFilter(data)
        | Map::CgroupArray(data)
        | Map::CgroupStorage(data)
        | Map::CgrpStorage(data)
        | Map::CpuMap(data)
        | Map::DevMap(data)
        | Map::DevMapHash(data)
        | Map::HashMap(data)
        | Map::HashOfMaps(data)
        | Map::InodeStorage(data)
        | Map::LpmTrie(data)
        | Map::LruHashMap(data)
        | Map::PerCpuArray(data)
        | Map::PerCpuCgroupStorage(data)
        | Map::PerCpuHashMap(data)
        | Map::PerCpuLruHashMap(data)
        | Map::PerfEventArray(data)
        | Map::ProgramArray(data)
        | Map::Queue(data)
        | Map::ReusePortSockArray(data)
        | Map::RingBuf(data)
        | Map::SockHash(data)
        | Map::SockMap(data)
        | Map::SkStorage(data)
        | Map::Stack(data)
        | Map::StackTraceMap(data)
        | Map::Unsupported(data)
        | Map::XskMap(data) => data,
    }
}
