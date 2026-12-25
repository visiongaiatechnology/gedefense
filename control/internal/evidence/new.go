// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package evidence

// Ledger construction: key loading, budget seeding, interrupted-rotation
// completion and the bounded startup verification. The runtime ML-DSA-87 key
// facade and the build version are injected by the composition root.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/secguard"
)

// Options carries the composition-root hooks of one ledger instance.
//
// The ML-DSA-87 key implementation is injected as a narrow factory: the runtime
// key facade lives in the composition root because policy, forensics and permits
// share it. A nil factory fails construction; there is no silent V1 fallback.
type Options struct {
	// TailLimit bounds the startup verification window. Values below 1 select
	// evidenceRecentLimit.
	TailLimit int
	// SoftwareVersion is recorded in rotation manifests.
	SoftwareVersion string
	// NewPQCSigner builds the ML-DSA-87 signer for new V2 records.
	NewPQCSigner func(keyPath string, storage *secguard.StorageCipher) (PQCSigner, error)
	// DefaultFabricSettings is the compiled-in Evidence block of the root
	// Integrity Fabric defaults. When zero, the package-local mirror is used
	// (tests). Production passes the root document so the initial policy and the
	// fallback budget have one source of truth.
	DefaultFabricSettings FabricSettings
}

// NewLedger opens or creates the evidence ledger at path.
func NewLedger(path, keyPath, storageKeyPath, nodeName string, maxBytes int64, options Options) (*Ledger, error) {
	return newLedgerWithTailLimit(path, keyPath, storageKeyPath, nodeName, maxBytes, options)
}

func newLedgerWithTailLimit(path, keyPath, storageKeyPath, nodeName string, maxBytes int64, options Options) (*Ledger, error) {
	tailLimit := options.TailLimit
	if tailLimit < 1 {
		tailLimit = evidenceRecentLimit
	}
	if !filepath.IsAbs(path) || !filepath.IsAbs(keyPath) {
		return nil, errors.New("evidence ledger and signing key paths must be absolute")
	}
	if maxBytes < 1<<20 {
		maxBytes = 64 << 20
	}
	for _, candidate := range []string{path, path + ".head", keyPath, keyPath + ".pub"} {
		if err := os.MkdirAll(filepath.Dir(candidate), 0o700); err != nil {
			return nil, err
		}
		if err := secguard.RejectSymlink(candidate); err != nil {
			return nil, err
		}
	}
	storage, err := secguard.NewStorageCipher(storageKeyPath, nodeName)
	if err != nil {
		return nil, fmt.Errorf("evidence encryption: %w", err)
	}
	publicKey, privateKey, err := loadOrCreateEvidenceKey(keyPath, storage)
	if err != nil {
		return nil, err
	}
	// V6.4.0 AP 5: ML-DSA-87 signer for new V2 records. The legacy Ed25519 key above stays
	// verification-only; a PQC key failure is fail-closed, never an Ed25519 write fallback.
	if options.NewPQCSigner == nil {
		return nil, errors.New("evidence PQC signer is not configured")
	}
	pqcSigner, err := options.NewPQCSigner(keyPath, storage)
	if err != nil {
		return nil, fmt.Errorf("evidence PQC signing key: %w", err)
	}
	// Construction must not reject a ledger the running service would accept.
	//
	// The administrable budget is not known yet at this point - the settings document is
	// applied afterwards - so checking against the constructor argument alone refused a
	// ledger that had legitimately grown under a raised policy. The failure was fatal and
	// happened before anything could report it: NewLedger returned an error, the
	// caller exited, and the service would not start until the file was cut back by hand.
	// The operator was locked out by the very budget they had been told to raise.
	//
	// The order is deliberate: permissive at construction, strict at runtime, where the
	// effective budget is finally known. A budget that is later lowered is still enforced
	// by the append path against effectiveMaxBytesLocked().
	fabricDefaults := options.DefaultFabricSettings
	if fabricDefaults.MaxBytes <= 0 {
		fabricDefaults = defaultFabricSettings()
	}
	constructionBudget := maxBytes
	if fallback := fabricDefaults.MaxBytes; fallback > constructionBudget {
		constructionBudget = fallback
	}
	// The effective budget starts as this constructor budget, floored the same way.
	//
	// The policy used to be seeded with the compiled-in default alone, and
	// effectiveMaxBytesLocked prefers the policy whenever it is set. A ledger built with
	// the operator's raised budget therefore still enforced 64 MiB: the administration
	// surface reported 256 MiB, the ledger stopped at 64 MiB, and once the file reached it
	// every append failed while Status() still called the ledger healthy. The platform
	// silently stopped recording evidence - the incident log and the forensic ledger both
	// went quiet - and every start logged "evidence ledger size budget exhausted" without
	// naming the disagreement that caused it. The two budgets have to start out equal.
	fabricDefaults.MaxBytes = constructionBudget
	ledger := &Ledger{
		path: path, headPath: path + ".head", keyPath: keyPath, publicPath: keyPath + ".pub",
		privateKey: privateKey, publicKey: publicKey, pqcSigner: pqcSigner, crypto: storage, maxBytes: maxBytes,
		policy:           fabricDefaults,
		recent:           make([]Record, 0, 256),
		incrementalChunk: evidenceIncrementalChunkRecords,
		softwareVersion:  options.SoftwareVersion,
	}
	if err := ledger.writeOrVerifyPublicKey(); err != nil {
		return nil, err
	}
	// A rotation that a crash interrupted is completed before anything is verified. The marker
	// means the sealed segment is already archived and its manifest matches, so only the swap is
	// missing; refusing to start over a half-finished file operation would repeat the failure
	// this change came from.
	if err := finishInterruptedEvidenceRotation(path, ledger.headPath, storage); err != nil {
		ledger.integrityErr = err
		return ledger, nil
	}
	// Startup verifies the authenticated checkpoint and a bounded tail of the chain.
	//
	// The whole history is covered by the incremental watermark pass after readiness, and by
	// the operator on demand. Paying for the history here meant the service could not start at
	// all once the ledger was large - the platform lost its dashboard and its release gate
	// because a forensic log had grown.
	head, sequence, recent, size, scope, verifyErr := verifyEvidenceFilesBounded(path, ledger.headPath, ledger.evidenceVerifier(), storage, constructionBudget, tailLimit)
	ledger.headHash = head
	ledger.sequence = sequence
	ledger.recent = recent
	ledger.expectedSize = size
	ledger.integrityErr = verifyErr
	ledger.verifyScope = scope
	if verifyErr == nil {
		// The epoch belongs to the authenticated checkpoint, not to the chain walk, so it is read
		// from the checkpoint the bounded verification just accepted. A missing checkpoint is the
		// normal empty-ledger state and means epoch 0; any other read failure is an integrity
		// condition and must not silently become a witness-visible epoch.
		if checkpoint, checkpointErr := readEvidenceCheckpoint(ledger.headPath, storage); checkpointErr == nil {
			ledger.ledgerEpoch = checkpoint.LedgerEpoch
		} else if !errors.Is(checkpointErr, os.ErrNotExist) {
			ledger.integrityErr = checkpointErr
		}
	}
	if scope == "full" && sequence > 0 && verifyErr == nil {
		// The bounded window covered the whole chain, so coverage is complete and the
		// authenticated watermark may say so. Later passes then only have to cover what is
		// written after this point instead of walking the history again.
		if err := ledger.writeWatermark(evidenceWatermark{Version: evidenceRecordVersion, LedgerEpoch: ledger.ledgerEpoch, Sequence: sequence, HeadHash: head}); err != nil {
			ledger.verifyScope = "tail"
		} else {
			now := time.Now().UTC()
			ledger.fullVerifiedAt = &now
		}
	}
	return ledger, nil
}
