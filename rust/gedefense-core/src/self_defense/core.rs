use super::*;

impl SelfDefenseCore {
    /// Pins the critical kernel maps under `pin_root` (best-effort; a host
    /// without bpffs degrades honestly instead of failing the core) and records
    /// the expected pin manifest plus a retained handle per installed pin.
    pub(crate) fn load(ebpf: &mut Ebpf, pin_root: &str) -> Self {
        let root = validate_pin_root(pin_root);
        let mut core = Self::empty();
        let Some(root) = root else {
            core.push_event(
                unix_millis(),
                KIND_BPFFS_UNAVAILABLE,
                CODE_PIN_ROOT_INVALID,
                b"pin-root",
            );
            return core;
        };
        core.pin_root = Some(root.clone());
        match prepare_pin_root(&root) {
            Ok(()) => {
                let (pinned, failed) = core.install_pins(ebpf, &root, true);
                if pinned == 0 {
                    // The bpffs is usable but no critical map could be pinned:
                    // the manifest cannot guard anything, so do not claim it can.
                    core.map_pin_state = MapPinState::Unavailable;
                    core.push_event(
                        unix_millis(),
                        KIND_BPFFS_UNAVAILABLE,
                        CODE_PIN_FAILED,
                        b"pin-none",
                    );
                } else {
                    // Partial restarts stay unusable until the heal path has
                    // either restored every missing pin or proven it cannot.
                    core.pins_usable = failed == 0;
                    if failed > 0 {
                        core.push_event(
                            unix_millis(),
                            KIND_BPFFS_UNAVAILABLE,
                            CODE_PIN_PARTIAL,
                            b"pin-partial",
                        );
                    }
                }
            }
            Err(code) => {
                // Boot-mount race: the path is valid but not (yet) a usable bpffs.
                // Register every available critical map with an independent
                // retained handle and an honest Missing entry (no identity), so
                // poll() can heal as soon as the root is mounted/usable. No pin
                // is attempted while the root is unusable.
                let (_pinned, failed) = core.install_pins(ebpf, &root, false);
                core.pins_usable = false;
                core.map_pin_state = MapPinState::Unavailable;
                core.map_pin_adopt_fail = failed as u64;
                core.push_event(unix_millis(), KIND_BPFFS_UNAVAILABLE, code, b"bpffs");
            }
        }
        core
    }
}

impl SelfDefenseCore {
    /// Runs the pin-manifest verification, the rate-limited pin self-healing and
    /// the canary self-test when due. Bounded and never blocking on the IPC path.
    pub(crate) fn poll(&mut self, now_ms: u64) {
        if !self.enabled {
            return;
        }
        self.reap_canary_worker(now_ms);
        if self.canary_worker.is_none() && self.canary.is_some() && now_ms >= self.canary_due_ms {
            self.start_canary_worker(now_ms);
        }
        if now_ms >= self.pin_verify_due_ms {
            if self.pins_usable {
                self.verify_pins(now_ms);
            }
            self.pin_verify_due_ms = now_ms.saturating_add(PIN_VERIFY_INTERVAL_MS);
        }
        self.heal_due(now_ms);
    }

    /// Production heal trigger: builds the real aya/`/proc` I/O adapter and
    /// applies the same cooldown/state machine the unit tests exercise with a
    /// fake [`HealIo`].
    fn heal_due(&mut self, now_ms: u64) {
        if !self.heal_needed() || now_ms < self.heal_due_ms {
            return;
        }
        let Some(root) = self.pin_root.clone() else {
            return;
        };
        let SelfDefenseCore {
            retained, manifest, ..
        } = self;
        let mut io = RealHealIo { retained };
        let report = heal_missing_pins(manifest, &root, &mut io);
        drop(io);
        self.apply_heal_report(now_ms, report);
    }

    /// Test seam: the same decision/heal state machine with an injected I/O
    /// adapter, so no unit test needs a real bpffs or a privileged kernel.
    #[cfg(test)]
    pub(super) fn heal_with_io(&mut self, now_ms: u64, io: &mut dyn HealIo) {
        if !self.heal_needed() || now_ms < self.heal_due_ms {
            return;
        }
        let Some(root) = self.pin_root.clone() else {
            return;
        };
        let report = heal_missing_pins(&mut self.manifest, &root, io);
        self.apply_heal_report(now_ms, report);
    }

    /// Current (not historical) manifest health counts used by
    /// `SELF_GUARD_STATUS`: after healing, missing/replaced must be 0 again
    /// while the bounded event history remains intact.
    pub(super) fn current_pin_counts(&self) -> (usize, usize) {
        let missing = self
            .manifest
            .iter()
            .filter(|entry| entry.state == PinState::Missing)
            .count();
        let replaced = self
            .manifest
            .iter()
            .filter(|entry| entry.state == PinState::Replaced)
            .count();
        (missing, replaced)
    }

    /// Additive PING suffix for the AP 6.4 map-pin restart outcome, computed
    /// from the current state on every call. The frozen `SELF_GUARD_STATUS`
    /// nine-field format is left untouched so an older control plane with its
    /// strict parser keeps working against a newer core.
    pub(crate) fn map_pin_ping_suffix(&self) -> String {
        format!(
            "+map-pins:map_pins={},map_pin_fresh={},map_pin_adopt_ok={},map_pin_adopt_fail={}",
            self.map_pin_state.token(),
            self.map_pin_fresh,
            self.map_pin_adopt_ok,
            self.map_pin_adopt_fail
        )
    }

    /// Test seam: run one verify+heal cycle exactly as `poll` does, routing
    /// pin inspection through `io` so no unit test touches host `/sys/fs/bpf`.
    #[cfg(test)]
    pub(super) fn poll_pins_with_io(&mut self, now_ms: u64, io: &mut dyn HealIo) {
        if now_ms >= self.pin_verify_due_ms {
            if self.pins_usable {
                self.verify_pins_with_io(now_ms, io);
            }
            self.pin_verify_due_ms = now_ms.saturating_add(PIN_VERIFY_INTERVAL_MS);
        }
        self.heal_with_io(now_ms, io);
    }

    #[cfg(test)]
    fn verify_pins_with_io(&mut self, now_ms: u64, io: &mut dyn HealIo) {
        let mut manifest = std::mem::take(&mut self.manifest);
        for entry in manifest.iter_mut() {
            let (state, code) = match io.target(&entry.path) {
                HealTarget::Missing => (PinState::Missing, CODE_PIN_MISSING),
                HealTarget::NotRegular => (PinState::Replaced, CODE_PIN_REPLACED_TYPE),
                HealTarget::Regular => match io.identity(&entry.path) {
                    Ok((dev, ino)) if dev == entry.dev && ino == entry.ino => {
                        (PinState::Healthy, 0)
                    }
                    Ok(_) => (PinState::Replaced, CODE_PIN_REPLACED_INODE),
                    Err(err_code) => (PinState::Replaced, err_code),
                },
            };
            if state == entry.state {
                continue;
            }
            entry.state = state;
            match state {
                PinState::Healthy => {
                    self.push_event(now_ms, KIND_PIN_RESTORED, 0, entry.name.as_bytes());
                }
                PinState::Missing => {
                    self.push_event(now_ms, KIND_PIN_MISSING, code, entry.name.as_bytes());
                }
                PinState::Replaced => {
                    self.push_event(now_ms, KIND_PIN_REPLACED, code, entry.name.as_bytes());
                }
            }
        }
        self.manifest = manifest;
    }

    fn heal_needed(&self) -> bool {
        !self.pins_usable
            || self
                .manifest
                .iter()
                .any(|entry| entry.state == PinState::Missing)
    }

    /// Applies one heal report: evidence first for blocked nodes, then the
    /// restored identities and the aggregate usability/counters.
    fn apply_heal_report(&mut self, now_ms: u64, report: HealReport) {
        self.heal_due_ms = now_ms.saturating_add(PIN_HEAL_COOLDOWN_MS);
        self.heal_attempts = self.heal_attempts.saturating_add(1);
        if report.root_failed {
            return;
        }
        for (name, code) in report.replaced {
            self.push_event(now_ms, KIND_PIN_REPLACED, code, name.as_bytes());
        }
        for restored in report
            .restored
            .into_iter()
            .chain(report.adopted.into_iter())
        {
            self.map_pin_adopt_ok = self.map_pin_adopt_ok.saturating_add(1);
            self.push_event(now_ms, KIND_PIN_RESTORED, 0, restored.name.as_bytes());
            let _ = (restored.dev, restored.ino);
        }
        let all_healthy = !self.manifest.is_empty()
            && self
                .manifest
                .iter()
                .all(|entry| entry.state == PinState::Healthy);
        if all_healthy {
            self.pins_usable = true;
            self.map_pin_state = MapPinState::Adopted;
        }
    }
}

impl SelfDefenseCore {
    /// `SELF_GUARD_SET <0|1>` -> `armed` / `disarmed`.
    pub(crate) fn set_enabled_token(&mut self, token: &str) -> Result<String, BoxError> {
        match token {
            "0" => {
                self.enabled = false;
                Ok("disarmed".to_owned())
            }
            "1" => {
                self.enabled = true;
                // Verify the manifest and run one canary cycle immediately:
                // arming must not leave a stale status behind.
                self.pin_verify_due_ms = 0;
                self.canary_due_ms = unix_millis();
                Ok("armed".to_owned())
            }
            _ => Err("SELF_GUARD_SET accepts 0 or 1".into()),
        }
    }
}

impl SelfDefenseCore {
    pub(super) fn empty() -> Self {
        Self {
            enabled: false,
            pins_usable: false,
            manifest: Vec::with_capacity(CRITICAL_MAPS.len()),
            pin_verify_due_ms: 0,
            canary: None,
            canary_state: CanaryState::Unknown,
            canary_due_ms: 0,
            canary_runs: 0,
            canary_failures: 0,
            canary_dead_reported: false,
            canary_worker: None,
            queue: VecDeque::with_capacity(TAMPER_QUEUE_CAPACITY),
            events_total: 0,
            dropped_total: 0,
            dropped_pending: 0,
            map_pin_state: MapPinState::Unavailable,
            map_pin_fresh: 0,
            map_pin_adopt_ok: 0,
            map_pin_adopt_fail: 0,
            pin_root: None,
            retained: Vec::new(),
            heal_due_ms: 0,
            heal_attempts: 0,
        }
    }
}
