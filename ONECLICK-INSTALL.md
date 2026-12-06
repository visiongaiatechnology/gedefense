# GeDefense 6.4.0 — GeDefense Vasili Edition (Community Edition / CE) One-Click Installer

## Install / Upgrade

```bash
chmod +x VGT_GeDefense_V6_6.4.0_OneClick.run
sudo ./VGT_GeDefense_V6_6.4.0_OneClick.run
```

The signed installer verifies its embedded signed release index,
release manifest (hybrid ML-DSA-87+SLH-DSA in 6.4.0; legacy Ed25519 only inside
the documented dual-verify window) and payload SHA-256 bindings before any
privileged action. It
then hands off to the transactional GeDefense full-stack installer, which stages
a versioned release, validates systemd and authenticated health paths, and rolls
back the previous installation if activation fails.

The release pipeline's 6.4.0 artifact set is a prebuilt, signed release: the control,
gateway, Rust core, parser-cell helper and eBPF artifacts are the exact binaries covered by the
signed release manifest and SBOM.

Fresh installations prompt for the public host/port, optional management CIDR,
and a dashboard password. Existing compatible configuration and secrets are
preserved transactionally.

## Non-destructive verification

```bash
sha256sum --check VGT_GeDefense_V6_6.4.0_OneClick.run.sha256
./VGT_GeDefense_V6_6.4.0_OneClick.run --help
```

The installer verifies its signed release index and manifest internally before
any privileged action; `--help` prints the supported options without modifying
the host. The build pipeline's final offline verification is the authoritative
artifact check (signed manifest/index, SBOM, provenance and SHA256SUMS).

## AIDE compatibility (Nemesis canaries)

Debian/Ubuntu commonly install AIDE (`dailyaidecheck.service`), which scans the
whole filesystem. Its read of the Nemesis canary decoys below
`/var/lib/vgt/gedefense/canaries` (`.aws_credentials`, `shadow.bak`) is a
legitimate AIDE read, but GeDefense's deception engine correctly classifies every
canary access as `CANARY_SUSPICIOUS_SYSTEM_ACCESS` (high severity) and applies
`FREEZE_EXECUTION` — the nightly integrity scan was frozen repeatedly by that
false positive.

When `/etc/aide/aide.conf.d` exists, the installer therefore writes exactly one
AIDE include file:

```
/etc/aide/aide.conf.d/99-vgt-gedefense-canaries
!/var/lib/vgt/gedefense/canaries
```

Guarantees of that step:

- idempotent and atomic (exclusive temp file in the same directory + `rename(2)`,
  no partially written rule), root:root `0644`, exactly one line,
- no foreign AIDE file is read, rewritten or removed; a foreign file at the
  managed path is never overwritten,
- hosts without `/etc/aide/aide.conf.d` are a logged no-op,
- symlinked or group/world-writable AIDE configuration paths are refused with a
  warning instead of followed (TOCTOU hardening).

**The canary protection stays active.** `control/deception.go` is unchanged:
every canary access that is not excluded through the AIDE rule still raises
`CANARY_SUSPICIOUS_SYSTEM_ACCESS` and can freeze the accessor. The rule only
removes the canary directory from AIDE's own file selection; it grants no process
any additional access.

Verify or remove the exclusion (uninstall path):

```bash
# exit 0 = AIDE absent (no-op) or rule present and correct
sudo /usr/libexec/gedefense/gedefense-aide-canary-exclusion --check

# remove only this managed file; the AIDE directory and all foreign rules stay
sudo /usr/libexec/gedefense/gedefense-aide-canary-exclusion --remove
```

Distribution packages apply the same rule through `gedefense-provision`
(`gedefense-provision.service`) and re-apply it from the package post-transaction
hook on install/upgrade, so already-provisioned hosts need no reboot; package
removal runs the helper's uninstall path (`--remove`). Both install paths install
the helper to `/usr/libexec/gedefense/gedefense-aide-canary-exclusion`.
Integration packaging paths that install GeDefense next to AIDE (for example the
AstraeaOS integration) can apply the very same rule after install with
`gedefense-aide-canary-exclusion --apply`.

## Supported install target

- Linux x86_64
- systemd as active init system
- APT, DNF/YUM, pacman or Zypper
- Internet access during first install for pinned Go/Rust toolchains
- Kernel/NIC capable of the GeDefense XDP/eBPF feature set
- A/B offline updates are applied by the native privileged updater worker; see
  [`docs/UPDATER.md`](docs/UPDATER.md) for bundle build/upload/apply/rollback

The target-host kernel/XDP qualification remains authoritative. A container or
source-level self-test cannot legitimately claim a real NIC attach or kernel
verifier PASS.
