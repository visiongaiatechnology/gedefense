# GeDefense Linux 6.4.0 — Troubleshooting & Diagnostics

---

## 1. Quick Service & Kernel Health Check

```bash
systemctl status gedefense-bpffs gedefense-core gedefense-control gedefense-access gedefense-capture-helper --no-pager
journalctl -u gedefense-core -u gedefense-control --since=-15min --no-pager
curl --fail http://127.0.0.1:9844/livez && curl --fail http://127.0.0.1:9844/readyz
cat /sys/kernel/security/lsm
```

---

## 2. Common Operational States & Fixes

### BPF-LSM Guards Report `inactive` (`Titan Exec Gate` / `CredentialGuard` / `BPF_GUARD`)
- **Symptom:** `/api/v1/antispyware/status` or Web UI shows BPF-LSM hooks `inactive`.
- **Cause:** The running Linux kernel does not have `bpf` enabled in `/sys/kernel/security/lsm`.
- **Fix:** Add `bpf` to your kernel boot `lsm=` parameter (preserving `lockdown,capability,landlock,yama,apparmor,bpf`) in GRUB/systemd-boot and reboot. GeDefense never fakes enforcement when `bpf` LSM is absent.

### Posture Shows `DEGRADED` After Updating Binaries
- **Symptom:** FIM reports tampered hashes or `xdr degraded` after manual file replacement.
- **Fix:** Always deploy via immutable versioned releases (`OneClick.run` or `install-beta.sh`), update `/etc/vgt/gedefense/xdr-baseline.json` digests if modifying local binaries cleanly, and seal the release baseline via `POST /api/v1/fim/baseline` (`"scope": "release"`, `"confirm": "REBASELINE RELEASE"`).

### Nightly AIDE Scan (`dailyaidecheck.service`) Frozen or Blocked
- **Symptom:** The distribution's AIDE scan stalls at `/var/lib/vgt/gedefense/canaries/`; the journal shows a canary incident (`CANARY_SUSPICIOUS_SYSTEM_ACCESS`, `FREEZE_EXECUTION`) for `aide` reading `.aws_credentials` or `shadow.bak`.
- **Cause:** AIDE scans the Nemesis canary decoys. Every access to a canary is (correctly) suspicious and triggers the deception response.
- **Fix:** Verify/repair the scoped exclusion — it removes only that canary directory from AIDE's file selection, never the canary protection:
  ```bash
  cat /etc/aide/aide.conf.d/99-vgt-gedefense-canaries
  sudo /usr/libexec/gedefense/gedefense-aide-canary-exclusion --check
  sudo /usr/libexec/gedefense/gedefense-aide-canary-exclusion --apply
  ```
  Hosts without `/etc/aide/aide.conf.d` need no exclusion. Uninstall removes only the managed file: `sudo /usr/libexec/gedefense/gedefense-aide-canary-exclusion --remove`. See [`operations/ONECLICK-INSTALL.md`](operations/ONECLICK-INSTALL.md).

### Cannot Promote `Canary → Enforce`
- **Symptom:** Promotion endpoint refuses transition with empty allowlist error.
- **Fix:** Add at least one verified operator management IP/CIDR (`[defense] allowlist` or Settings UI), restart/reconcile so XDP shows `Allowlist SYNC`, then retry promotion.

### `systemd 255+` Fails Pinning eBPF Maps Under `/sys/fs/bpf/gedefense`
- **Symptom:** Core reports read-only `/sys/fs/bpf` inside systemd sandbox.
- **Fix:** Ensure `gedefense-bpffs.service` is active (pre-creates `/sys/fs/bpf/gedefense`) and `gedefense-core.service` includes `-/sys/fs/bpf/gedefense` in `ReadWritePaths`. Run `bash scripts/validate-systemd.sh` to verify.

### `EMERGENCY_STOP` Triggered (`/readyz` Returns Error, `/livez` OK)
- **Check:** Verify whether `/var/lib/vgt/gedefense/EMERGENCY_STOP` exists and inspect `GET /api/v1/release`.
- **Recovery:** Review signed forensics, verify no active compromise, clear via `POST /api/v1/release/emergency-stop/clear`, inspect kernel maps, and re-promote cautiously from `observe`.

---

## 3. Update Bundle Staged but Not Applied (6.4.0)

- **Symptom:** The Updates area reports a job as `staged`, but the running release version does not change.
- **Cause:** `staged` means verified and queued for the privileged worker. The worker performs the zero-trust second verification, preflight, A/B slot swap and health gate asynchronously; a failed gate triggers an automatic rollback instead of an applied update.
- **Check / fix:** Inspect `GET /gateway/updates/status` (`jobs`, `update_window`, `slots`, `last_update_result`) and the updater worker logs (`journalctl -u gedefense-updater`). Reject a bundle that should not be applied via the Updates UI (critical step-up + reason). Contract, window and rollback: [`UPDATER.md`](UPDATER.md) · [`UPDATER-UPLOAD.md`](UPDATER-UPLOAD.md) · [`UPDATER-WINDOW.md`](UPDATER-WINDOW.md) · [`UPDATER-UI.md`](UPDATER-UI.md). Real-host upgrade/rollback rehearsal remains **NOT_TESTED** in the repository and is operator acceptance.
