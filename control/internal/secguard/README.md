# internal/secguard — Layer-1 security foundation

**Purpose:** shared security primitives extracted from the Wave-0 `package main`
root: tokens, the component-wise Linux path jail, the FIM security-root preset,
the authenticated storage envelope (AES-256-GCM, KMAC256 v2 / legacy HMAC-SHA-256
v1 KDF), and the behavior-profile and incident-record MAC primitives.

**Trust boundary:** handles key material, file modes, path components and
MAC/KDF inputs. It never parses network input, decides authorisation/policy, or
logs secrets/key bytes. Imports only the Go standard library and `control/pqc`
(Layer 1); never `internal/config`, Layers 2–4, or `package main`.

**Contents (Welle 1):**
- `security.go` — `LoadOrCreateToken`, `ReadDashboardToken`, `RotateDashboardToken`,
  `AdoptDashboardToken`, `LoadOrCreateBinaryKey`, `RandomBytesHex`, `TokenEqual`.
- `secure_io.go` — `RejectSymlink`, `AtomicWriteFile` (final-component scope;
  ancestors not covered — use `OpenBeneath`).
- `path_jail_linux.go` / `path_jail_other.go` — `OpenBeneath`, `RemoveBeneath`,
  `RenameBeneath`, `EnsureCanaryDirectory`, `JailPathIsSymlinked`, `NoFollowFlag`;
  non-Linux refuses with `ErrJailUnsupported` (no downgrade).
- `security_roots.go` — `SecurityProtectionRootCandidates`, `SecurityProtectionRootLimit`,
  `SecurityProtectionRoots(..., candidates)`.
- `storage_crypto.go` + `kdf_storage.go` — `StorageCipher`, `NewStorageCipher`,
  `Encrypt`/`Decrypt`/`DecryptForMigration`, `NodeName`, `StorageAAD`, schema/KDF
  constants, `MACLegacyVerifyEnabled`, `ErrMACLegacyVerifyDisabled`, `ErrStoragePlaintext`.
- `mac_behavior.go` — `BehaviorMACV1/V2`, `VerifyBehaviorMAC`, `BehaviorMACDocument`
  (projection; the document struct stays in package main).
- `mac_incident.go` — `DeriveHMACSubkey`, `IncidentRecordMAC`, `DeriveIncidentSubkeyV2`,
  `IncidentRecordMACV2`, `VerifyIncidentRecordMAC` (via `IncidentMACBinding`).
  `IncidentLogger`, `ReadRecent`, `readIncidentPayload`, `behaviorDocument` and
  `XDRIncident` stay in package main (bound to XDR/domain types; `mac_incident_read.go`).

**Compatibility:** `control/secguard_compat.go` keeps every historical `package main`
name/signature as a type, constant, identity-preserving error or thin wrapper;
`control/policy.go` keeps the documented `atomicWriteFile` entrypoint. New code
imports this package directly; the facade goes away in Welle 5.
**Layer:** 1 (0 backward dependencies). See root `ARCHITECTURE.md`.
**Tests:** `go test -count=1 ./internal/secguard` runs the moved token/KDF suites
(`security_test.go`, `kdf_storage_test.go`); the path-jail, root-preset, MAC/behavior,
incident-log and source-scanning guards run from `control/*_test.go` via the facade.
