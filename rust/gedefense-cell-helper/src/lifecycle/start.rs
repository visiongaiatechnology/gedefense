//! FIND-001 phased start (child module of `lifecycle`): prepare attaches PID 1
//! behind a barrier; start releases it only after the host-policy ACK and then
//! verifies the parser's real cgroup membership.

use super::*;

impl CellRegistry {
    /// Legacy `CELL_CREATE` path (kept for older control planes): prepare+start.
    pub fn create(
        &mut self,
        profiles: &[Profile],
        req: &CreateRequest,
        staging_inputs: &Path,
        staging_exports: &Path,
        gedefense_uid: u32,
        now: TimeSample,
    ) -> Result<CellRecord, ErrorCode> {
        let record = self.prepare(
            profiles,
            req,
            staging_inputs,
            staging_exports,
            gedefense_uid,
            now,
        )?;
        self.start(&record.uuid, record.generation, record.cgroup_id)
    }

    /// FIND-001 phase 1 (`CELL_PREPARE`): create the cgroup, spawn PID 1 up to the
    /// start barrier, attach PID 1 and verify the attachment. PID 1 does not fork
    /// the parser yet, so the parser cannot escape the cgroup by being forked
    /// before the attach. The cell stays `Spawned`, never `Isolated`.
    pub fn prepare(
        &mut self,
        profiles: &[Profile],
        req: &CreateRequest,
        staging_inputs: &Path,
        staging_exports: &Path,
        gedefense_uid: u32,
        now: TimeSample,
    ) -> Result<CellRecord, ErrorCode> {
        if self.active_count() >= self.max_cells {
            return Err(ErrorCode::CellLimit);
        }
        let profile = config::find_profile(profiles, &req.profile_id)?.clone();
        let input = InputMeta {
            token: req.input_token.clone(),
            sha256: req.input_sha256.clone(),
            size: req.input_size,
        };
        let (input_path, input_file) = config::validate_input_fd(
            staging_inputs,
            &input,
            gedefense_uid,
            profile.max_input_bytes,
        )?;
        let limits = Limits::clamp_for(&profile, req.ttl_seconds, req.max_rss_bytes, req.max_pids);
        let uuid = self.new_uuid()?;
        let generation = self.next_generation();
        let cgroup_path = self.cgroup_root.join(format!("{}{}", CGROUP_PREFIX, uuid));
        self.cg_create(&cgroup_path, &limits)?;
        let export_target = match export::ExportTarget::open(
            staging_exports,
            &uuid,
            self.gedefense_gid.map(|gid| (0, gid)),
        ) {
            Ok(t) => t,
            Err(code) => {
                self.cg_remove(&cgroup_path);
                return Err(code);
            }
        };
        let root_dir = self.cell_root.join(&uuid);
        fs::create_dir_all(&root_dir).map_err(|_| ErrorCode::Internal)?;
        let spec = CellSpec {
            uuid: uuid.clone(),
            generation,
            profile_id: profile.id.clone(),
            binary: profile.binary.clone(),
            binary_sha256: profile.sha256.clone(),
            argv: profile.argv.clone(),
            env_allow: profile.env_allow.clone(),
            wayland: profile.wayland,
            pipewire: profile.pipewire,
            input_path: input_path.clone(),
            input_fd: Some(std::sync::Arc::new(std::os::fd::OwnedFd::from(input_file))),
            input_size: req.input_size,
            input_sha256: req.input_sha256.clone(),
            input_token: req.input_token.clone(),
            export_fd: export_target.fd(),
            export_path: export_target.path().to_path_buf(),
            limits,
            uid: DEFAULT_CELL_UID,
            gid: DEFAULT_CELL_GID,
            root_dir: root_dir.clone(),
        };
        let handle = match crate::sandbox::spawn(&spec) {
            Ok(h) => h,
            Err(code) => {
                self.cg_remove(&cgroup_path);
                let _ = fs::remove_file(export_target.path());
                let _ = fs::remove_dir_all(&root_dir);
                return Err(code);
            }
        };
        let mut handle = handle;
        let cgroup_id = match self.cg_attach(&cgroup_path, handle.pid) {
            Ok(id) => id,
            Err(code) => {
                let _ = crate::sandbox::kill(&mut handle);
                self.cg_remove(&cgroup_path);
                let _ = fs::remove_file(export_target.path());
                let _ = fs::remove_dir_all(&root_dir);
                return Err(code);
            }
        };
        if let Err(code) = self.cg_verify_attached(&cgroup_path, handle.pid) {
            let _ = crate::sandbox::kill(&mut handle);
            self.cg_remove(&cgroup_path);
            let _ = fs::remove_file(export_target.path());
            let _ = fs::remove_dir_all(&root_dir);
            return Err(code);
        }
        let expires_at = now.wall_s.saturating_add(limits.ttl_seconds);
        handle.cgroup_id = cgroup_id;
        handle.cgroup_path = cgroup_path.clone();
        handle.export_fd = export_target.fd();
        handle.export_path = export_target.path().to_path_buf();
        handle.started_at = now.wall_s;
        handle.expires_at = expires_at;
        let record = CellRecord {
            uuid: uuid.clone(),
            generation,
            profile: profile.id.clone(),
            state: CellState::Spawned,
            pid: handle.pid,
            cgroup_id,
            cgroup_path,
            created_at: now.wall_s,
            expires_at,
            export_size: 0,
            export_sha256: String::new(),
            burn_reason: String::new(),
            evidence_id: String::new(),
        };
        let deadline_mono_ms = now
            .mono_ms
            .saturating_add(limits.ttl_seconds.saturating_mul(1000));
        self.entries.insert(
            uuid,
            CellEntry {
                record: record.clone(),
                handle,
                input_path,
                export: Some(export_target),
                sealed: None,
                deadline_mono_ms,
                frozen: false,
                max_export_bytes: limits.max_export_bytes,
                sealed_seq: 0,
            },
        );
        Ok(record)
    }
    /// FIND-001 phase 2 (`CELL_START`): release the PID 1 barrier only after the
    /// control plane applied the host policies, then verify that the forked
    /// parser really lives in the cell cgroup. Only this verified transition may
    /// report `Isolated`; any failure leaves the cell un-isolated for a burn.
    pub fn start(
        &mut self,
        uuid: &str,
        generation: u64,
        cgroup_id: u64,
    ) -> Result<CellRecord, ErrorCode> {
        let (cgroup_path, pid1) = {
            let entry = self.checked_entry_mut(uuid, generation, cgroup_id)?;
            if entry.record.state != CellState::Spawned {
                return Err(ErrorCode::StaleGeneration);
            }
            (entry.record.cgroup_path.clone(), entry.handle.pid)
        };
        {
            let entry = self.entries.get_mut(uuid).ok_or(ErrorCode::UnknownCell)?;
            crate::sandbox::start(&mut entry.handle)?;
        }
        if let Err(code) = self.cg_verify_parser(&cgroup_path, pid1) {
            // The parser was released but is not provably in the cgroup: never
            // claim isolation. The manager burns the cell after this error.
            return Err(code);
        }
        let entry = self.entries.get_mut(uuid).ok_or(ErrorCode::UnknownCell)?;
        entry.record.state = CellState::Isolated;
        Ok(entry.record.clone())
    }

    /// Verifies that the PID 1 task of a pending/started cell is a member of the
    /// expected cgroup. Real cgroup2 mounts are checked through `/proc/<pid>/cgroup`
    /// and `cgroup.procs`; fake-cgroup unit tests only use the procs file.
    fn cg_verify_attached(&self, path: &Path, pid: i32) -> Result<(), ErrorCode> {
        if pid <= 0 {
            return Err(ErrorCode::Internal);
        }
        let procs = fs::read_to_string(path.join("cgroup.procs"))
            .map_err(|_| ErrorCode::SandboxUnavailable)?;
        if !procs.lines().any(|line| line.trim() == pid.to_string()) {
            return Err(ErrorCode::SandboxUnavailable);
        }
        if self.fake_cgroup {
            return Ok(());
        }
        let Some(expected) = cgroup_relative_member_path(path) else {
            return Err(ErrorCode::SandboxUnavailable);
        };
        let member = fs::read_to_string(format!("/proc/{pid}/cgroup"))
            .map_err(|_| ErrorCode::SandboxUnavailable)?;
        if !member
            .lines()
            .any(|line| proc_cgroup_member_matches(line, &expected))
        {
            return Err(ErrorCode::SandboxUnavailable);
        }
        Ok(())
    }

    /// FIND-001 proof: after the barrier release the parser is a child of PID 1
    /// (same PID namespace) and must appear in the target cgroup.
    fn cg_verify_parser(&self, path: &Path, pid1: i32) -> Result<(), ErrorCode> {
        if self.fake_cgroup {
            return Ok(());
        }
        self.cg_verify_attached(path, pid1)?;
        let children = fs::read_to_string(format!("/proc/{pid1}/task/{pid1}/children"))
            .map_err(|_| ErrorCode::SandboxUnavailable)?;
        let parser = children
            .split_whitespace()
            .filter_map(|raw| raw.parse::<i32>().ok())
            .next()
            .ok_or(ErrorCode::SandboxUnavailable)?;
        if parser <= 1 {
            return Err(ErrorCode::SandboxUnavailable);
        }
        let Some(expected) = cgroup_relative_member_path(path) else {
            return Err(ErrorCode::SandboxUnavailable);
        };
        let member = fs::read_to_string(format!("/proc/{parser}/cgroup"))
            .map_err(|_| ErrorCode::SandboxUnavailable)?;
        if !member
            .lines()
            .any(|line| proc_cgroup_member_matches(line, &expected))
        {
            return Err(ErrorCode::SandboxUnavailable);
        }
        let procs = fs::read_to_string(path.join("cgroup.procs"))
            .map_err(|_| ErrorCode::SandboxUnavailable)?;
        if !procs.lines().any(|line| line.trim() == parser.to_string()) {
            return Err(ErrorCode::SandboxUnavailable);
        }
        Ok(())
    }
}
