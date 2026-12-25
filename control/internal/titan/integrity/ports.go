// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package integrity

import (
	"context"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/evidence"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// Observer is the platform sensor. Implementations are bounded and must stop
// when the context is cancelled.
type Observer interface {
	Run(ctx context.Context, roots []string, out chan<- Observation) error
}

// BaselineRecord is the narrow FIM baseline projection required by Titan.
type BaselineRecord struct {
	SHA256 string
	Size   int64
}

// BaselineLookup exposes the already verified FIM baseline to the trust engine.
type BaselineLookup interface {
	TitanBaselineRecord(path string) (BaselineRecord, uint64, bool)
}

// PackageOwner is package-manager ownership evidence for one path.
type PackageOwner struct {
	Manager string
	Package string
}

// PackageVerifier resolves package ownership with a bounded, local query.
// A missing verifier or a missing manager is missing evidence and must lower
// trust, never raise it.
type PackageVerifier interface {
	Owner(ctx context.Context, path string) (PackageOwner, bool, error)
}

// ContextProvider exposes time-correlated XDR context. Titan never turns this
// into actor attribution: a temporal correlation is labelled TEMPORAL and
// nothing more.
type ContextProvider interface {
	RecentIncidents(ctx context.Context, since time.Time) (int, error)
}

// ContainmentResult describes one verified quarantine transaction.
type ContainmentResult struct {
	TransactionID string
	ObjectID      string
	SHA256        string
}

// Containment is the existing quarantine transaction applier. Titan must never
// delete and must never report containment it did not verify.
type Containment interface {
	RequestContain(ctx context.Context, path, reason string) (ContainmentResult, error)
	Items() []QuarantineItem
}

// Deps are the real host integrations handed in by the composition root.
type Deps struct {
	Version     string
	DataRoot    string
	FIM         BaselineLookup
	Packages    PackageVerifier
	Context     ContextProvider
	Containment Containment
	Observer    Observer
	Evidence    func(evidence.Record) error
	Events      func(state.Event)
	Now         func() time.Time
}
