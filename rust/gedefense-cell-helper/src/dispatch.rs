//! Request dispatch for the closed VGT5 command set: `Reply` (bounded `k=v`
//! fields or a raw LIST payload plus optional export FD) and the `dispatch`
//! match mapping each `Command` onto lifecycle operations.

use super::check::{lookup_user, read_bpf_lsm, sandbox_available};
use super::cli::{Cli, CONTROL_USER};
use crate::lifecycle::{CellRegistry, CreateRequest, TimeSample};
use crate::protocol::{self, Command, Request};
use crate::types::{
    Capabilities, ErrorCode, Profile, HARD_MAX_EXPORT_BYTES, HARD_MAX_INPUT_BYTES, MAX_TTL_SECONDS,
};
use std::os::fd::RawFd;

/// One protocol reply: bounded `k=v` fields or a raw payload (LIST), optional FD.
pub(crate) struct Reply {
    pub(crate) fields: Vec<(&'static str, String)>,
    pub(crate) raw: Option<Vec<u8>>,
    pub(crate) fd: Option<RawFd>,
}
impl Reply {
    fn fields(fields: Vec<(&'static str, String)>) -> Reply {
        Reply {
            fields,
            raw: None,
            fd: None,
        }
    }
}
pub(crate) fn dispatch(
    req: &Request,
    profiles: &[Profile],
    cli: &Cli,
    registry: &mut CellRegistry,
) -> Result<Reply, ErrorCode> {
    let num = |name: &str| -> Result<u64, ErrorCode> {
        req.get(name)?
            .parse::<u64>()
            .map_err(|_| ErrorCode::BadRequest)
    };
    match req.command {
        Command::CellCapabilities => Ok(Reply::fields(
            Capabilities {
                sandbox: sandbox_available(),
                profiles: profiles.iter().map(|p| p.id.clone()).collect(),
                max_concurrent: registry.max_cells(),
                max_input_bytes: HARD_MAX_INPUT_BYTES,
                max_export_bytes: HARD_MAX_EXPORT_BYTES,
                ttl_max_seconds: MAX_TTL_SECONDS,
                bpf_lsm: read_bpf_lsm(),
            }
            .payload_fields(),
        )),
        Command::CellCreate => {
            let create = CreateRequest {
                profile_id: req.get("profile")?.to_string(),
                input_token: req.get("input_token")?.to_string(),
                input_sha256: req.get("input_sha256")?.to_string(),
                input_size: num("input_size")?,
                ttl_seconds: num("ttl_seconds")?,
                max_rss_bytes: num("max_rss_bytes")?,
                max_pids: num("max_pids")?,
            };
            let uid = lookup_user(CONTROL_USER)
                .map(|(uid, _)| uid)
                .ok_or(ErrorCode::Internal)?;
            let record = registry.create(
                profiles,
                &create,
                &cli.staging_inputs,
                &cli.staging_exports,
                uid,
                TimeSample::now(),
            )?;
            Ok(Reply::fields(vec![
                ("uuid", record.uuid),
                ("generation", record.generation.to_string()),
                ("cgroup_id", record.cgroup_id.to_string()),
                ("cgroup_path", record.cgroup_path.display().to_string()),
                ("pid", record.pid.to_string()),
                ("expires_at", record.expires_at.to_string()),
                ("sandbox", "true".to_string()),
                ("netns", "true".to_string()),
            ]))
        }
        Command::CellPrepare => {
            let create = CreateRequest {
                profile_id: req.get("profile")?.to_string(),
                input_token: req.get("input_token")?.to_string(),
                input_sha256: req.get("input_sha256")?.to_string(),
                input_size: num("input_size")?,
                ttl_seconds: num("ttl_seconds")?,
                max_rss_bytes: num("max_rss_bytes")?,
                max_pids: num("max_pids")?,
            };
            let uid = lookup_user(CONTROL_USER)
                .map(|(uid, _)| uid)
                .ok_or(ErrorCode::Internal)?;
            let record = registry.prepare(
                profiles,
                &create,
                &cli.staging_inputs,
                &cli.staging_exports,
                uid,
                TimeSample::now(),
            )?;
            Ok(Reply::fields(vec![
                ("uuid", record.uuid),
                ("generation", record.generation.to_string()),
                ("cgroup_id", record.cgroup_id.to_string()),
                ("cgroup_path", record.cgroup_path.display().to_string()),
                ("pid", record.pid.to_string()),
                ("expires_at", record.expires_at.to_string()),
                ("sandbox", "true".to_string()),
                ("netns", "true".to_string()),
            ]))
        }
        Command::CellStart => {
            registry.start(req.get("uuid")?, num("generation")?, num("cgroup_id")?)?;
            Ok(Reply::fields(vec![("state", "isolated".to_string())]))
        }
        Command::CellList => {
            let rows: Vec<Vec<(&str, String)>> = registry
                .list()
                .into_iter()
                .map(|r| {
                    vec![
                        ("uuid", r.uuid),
                        ("generation", r.generation.to_string()),
                        ("cgroup_id", r.cgroup_id.to_string()),
                        ("profile", r.profile),
                        ("state", r.state.as_str().to_string()),
                        ("expires_at", r.expires_at.to_string()),
                        ("pid", r.pid.to_string()),
                        ("export_size", r.export_size.to_string()),
                    ]
                })
                .collect();
            Ok(Reply {
                fields: Vec::new(),
                raw: Some(protocol::encode_list_payload(&rows)?),
                fd: None,
            })
        }
        Command::CellFreeze => {
            registry.freeze(req.get("uuid")?, num("generation")?, num("cgroup_id")?)?;
            Ok(Reply::fields(vec![("state", "applied".to_string())]))
        }
        Command::CellUnfreeze => {
            registry.unfreeze(req.get("uuid")?, num("generation")?, num("cgroup_id")?)?;
            Ok(Reply::fields(vec![("state", "deleted".to_string())]))
        }
        Command::CellBurn => {
            let meta = registry.burn(
                req.get("uuid")?,
                num("generation")?,
                num("cgroup_id")?,
                req.get("evidence_id")?,
                req.get("reason")?,
                TimeSample::now(),
            )?;
            Ok(Reply::fields(vec![
                ("burned", "true".to_string()),
                ("export_size", meta.size.to_string()),
                ("export_sha256", meta.sha256),
            ]))
        }
        Command::CellExportRead => {
            let (fd, meta) = registry.export_read(req.get("uuid")?, num("generation")?)?;
            Ok(Reply {
                fields: vec![
                    ("size", meta.size.to_string()),
                    ("sha256", meta.sha256),
                    ("type", meta.kind),
                ],
                raw: None,
                fd: Some(fd),
            })
        }
        Command::CellHealth => Ok(Reply::fields(registry.health().payload_fields())),
    }
}
