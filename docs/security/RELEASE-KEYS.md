# Release signing keys

This repository publishes the Ed25519 public key used to sign GeDefense release
artifacts. Private keys are never stored in the repository or CI; the release
private key remains offline.

## 5.2.0 (2026-11-14) and 5.0.0-beta.2 (2026-10-25) offline signer

- Signer: `ed25519:e011a96c7c6ab4f6`
- Public key (32 raw bytes, hex):
  `e011a96c7c6ab4f6b0d8c80edcb414c0593d675c2fb65494cffe7f53ac621b6e`
- SHA-256 of the public key:
  `23d8adf811ddef1b678146569b540c694daf3c4fea7272be2e57c974b93178b3`
- Public key file:
  [`release/gedefense-release-2026-10-25.ed25519.pub`](../../release/gedefense-release-2026-10-25.ed25519.pub)

The installer embeds this public key and verifies the signed release index,
SBOM and build provenance before it executes any privileged step.

## 5.1.0-beta.3 (2026-10-29) historical signer

- Signer: `ed25519:2ec8259b2e45a496`
- Public key (32 raw bytes, hex):
  `2ec8259b2e45a4963617d40ab984baddd89fdab740560081e7eb8c8bbf116c72`
- SHA-256 of the public key:
  `716a08d725742588e9e9d8fa3877a37706ee4c96a9318b54addf1cfe5fcc367a`
- Public key file:
  [`release/gedefense-release-2026-10-29.ed25519.pub`](../../release/gedefense-release-2026-10-29.ed25519.pub)

## Deterministic release-root key derivation (AP 27 / Point 1)

Modern GeDefense releases derive the three offline signing roles from **one
high-entropy master seed** (or a strong passphrase) instead of keeping loose
`.key` files. Both implementations use the same byte-exact KDF:

```text
DOMAIN = "VGT-RELEASE-ROOT-KEY-DERIVE-V1\n"
salt   = SHA-512(DOMAIN || "scrypt-salt-v1")
IKM    = scrypt(password=master_input, salt, N=2^15, r=8, p=1, dkLen=64)  # RFC 7914
subkey = HKDF-SHA-512(secret=IKM, salt=DOMAIN,
                      info=DOMAIN || purpose || 0x00 || u32be(index), L)
```

| purpose | length | key role |
|---|---|---|
| `ed25519-release-v1` | 32 | legacy Ed25519 release/manifest/index key |
| `mldsa87-release-v1` | 32 | FIPS 204 ML-DSA-87 seed |
| `slhdsa-shake256s-release-v1` | 128 | FIPS 205 SLH-DSA-SHAKE-256s key material |

The `index` (uint32) selects a rotation slot; index 0 is the initial release
root, index >= 1 is the rotation/overlap key. The same master seed and index
always derive the same public keys on any machine.

### Generate the offline material (never in the repository)

Use a high-entropy master seed file (`0600`, raw 32 bytes or 64 hex chars or
base64 of 32 bytes) for production:

```bash
# Go: full public material, signer-compatible files
vgt-release-sign derive-release-key \
  --master-seed-file /offline/vgt-release-master.seed \
  --key-index 0 --out-private /offline/vgt-release-0 --out-public /offline/vgt-release-0-public

# Python stdlib: Ed25519 + ML-DSA seed only (PQC public/SLH key generation needs Go)
python3 scripts/release-tool.py derive-release-key \
  --master-seed-file /offline/vgt-release-master.seed --key-index 0 \
  --out-private /offline/vgt-release-0
```

Human passphrases are supported through `--passphrase-stdin` (preferred; no
argv leak) or `VGT_RELEASE_MASTER_PASSPHRASE`; they must be strong and unique.
`--emit-pin` prints only `RELEASE_SIGNING_PUBLIC_KEY=<64-hex>` for self-build
pinning (`-ldflags` / `RELEASE_SIGNING_PUBLIC_KEY`; see the Track-B pinning
task for `RELEASE_SIGNING_OVERLAP_PUBLIC_KEY` and `--release-key-fingerprint`).

### Output file contract (Go `--out-private` / `--out-public`)

| file | bytes | mode | consumed by |
|---|---|---|---|
| `ed25519-private.key` | 64 (seed‖public) | 0600 | `RELEASE_SIGNING_PRIVATE_KEY` (`build-offline-update-bundle.sh`, `vgt-release-sign sign --legacy-ed25519`) |
| `mldsa87.seed` | 32 | 0600 | `GEDEFENSE_PQC_RELEASE_MLDSA87_SEED` / `sign --ml-key` |
| `slhdsa.sk` | 128 | 0600 | `GEDEFENSE_PQC_RELEASE_SLH_KEY` / `sign --slh-key` |
| `ed25519-public.key` | 32 raw | 0644 | `RELEASE_SIGNING_PUBLIC_KEY` pin |
| `mldsa87.pub` | 2592 raw | 0644 | hybrid registry / diagnostics |
| `slhdsa.pub` | 64 raw | 0644 | hybrid registry / diagnostics |
| `root-keys.json` | hybrid root-key registry | 0644 | `GEDEFENSE_PQC_ROOT_KEYS` (shipped public-only copy at `release/pqc-root-keys.json` -> installed `/etc/vgt/gedefense/pqc-root-keys.json`) |

Private files are written atomically, 0600, and never overwrite an existing
file without `--force`. Python writes only the two files its stdlib path can
finalize (`ed25519-private.key`, `mldsa87.seed`) plus the Ed25519 public key;
`slhdsa.sk` and the PQC public registry are Go-only because FIPS 205 key
generation (`PK.root`) is not implementable from the stdlib alone.

### Recovery, rotation, and what is not automated

- **Backup:** the master seed/passphrase is the only long-lived secret. Store it
  offline (paper/HSM-backed password manager) in two independent locations;
  losing it loses the ability to re-derive the release keys (existing public
  anchors remain verifiable, but no new signatures for that root slot).
- **Rotation:** derive the next index and publish the overlap public key before
  switching; keep the previous public key pinned for verification during the
  overlap window, then retire it. No private key ever needs to move.
- **Verification:** commit only public anchors (public-key hex/fingerprint) and
  verify them out-of-band; never commit derived private files or the master seed.
- **NOT_TESTED:** HSM/TPM/Smartcard binding of the master seed, physical offline
  ceremony controls, and SLH-DSA public derivation in the Python path. The KDF
  itself is covered by RFC 7914 scrypt KATs, a shared test-only cross-language
  passphrase, and public-only fixtures in
  `control/internal/releasekey/derive_test.go` /
  `scripts/tests/test_release_tool.py`.
