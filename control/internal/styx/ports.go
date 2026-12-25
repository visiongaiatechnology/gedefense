// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

// Package styx holds the Layer-3 StyX core: the Go-side egress evaluation engine
// (shared SSRF/cloud-metadata classification, scoped allowlist, threat-intel
// shield, incident emission) and the passive beacon/exfiltration detector
// (aggregated flow telemetry, periodicity/asymmetry/direct-IP signals, bounded
// LRU state, dedupe, degraded hysteresis).
//
// Welle 4 / S1–S3 moved styx_egress.go, styx_beacon.go, styx_phase2*.go, the
// policy syncer and the cgroup identity resolution here. The composition root
// owns *XDREngine state, the evidence-first incident path, the HTTP views and
// the incident correlator; the pure engines below depend only on the ports in
// this file and on internal/coreipc, internal/settings and internal/state.
package styx

import (
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// ThreatMatcher is the read-only membership surface of one live threat feed.
// *feeds.ThreatIndex implements it directly (ContainsString); the egress engine
// stores the live index value, so in-place feed reloads stay visible without a
// generation cache.
//
// A nil ThreatMatcher means "no threat intelligence attached". Callers must not
// store a typed nil *ThreatIndex in the interface: the root wiring only calls
// SetThreatIndex when feeds.BlockIndex() returned a non-nil pointer.
type ThreatMatcher interface {
	ContainsString(raw string) bool
}

// StoryIngestor is the attack-story correlation surface used by the egress
// engine and the beacon detector to enrich one incident. The root adapter
// (styxStoryIngestor in control/xdr.go) wraps *IncidentCorrelator and returns
// ok=false for a nil correlator and whenever the correlator rejects the node;
// the engines then fall back to the single node's own digest, exactly like the
// previous inline correlator path.
//
// A nil StoryIngestor is valid and means "no correlator attached". Callers must
// pass an untyped nil, never a typed nil *IncidentCorrelator.
type StoryIngestor interface {
	IngestStory(now time.Time, actor, entityFamily, category string, node state.AttackStoryNode) (nodes []state.AttackStoryNode, evidenceRoot string, ok bool)
}

// PolicyCore is the subset of the authenticated core client the policy syncer
// needs (the STYX_* command family). *coreipc.Client (root alias *CoreClient)
// implements it directly. It exists as an interface so the ordering/fail-safe
// contract is testable without a privileged core or a Unix socket.
//
// A nil PolicyCore means "no privileged core client attached"; the syncer then
// reports capability-missing. Callers must pass an untyped nil, never a typed
// nil *coreipc.Client (or root *CoreClient).
type PolicyCore interface {
	StyxVersion() (string, error)
	StyxEpoch() (string, error)
	StyxGlobal(mode, flags uint8) error
	StyxModeSet(cgroupID uint64, mode, flags uint8) error
	StyxModeDel(cgroupID uint64) error
	StyxAllowAdd(family uint8, scope string, cgroupID uint64, cidr string, portLo, portHi uint16, protoMask uint8) error
	StyxAllowDel(family uint8, scope string, cgroupID uint64, cidr string, portLo, portHi uint16, protoMask uint8) error
	StyxResolverAdd(family uint8, cidr string) error
	StyxResolverDel(family uint8, cidr string) error
}

// CgroupResolver resolves one canonical logical cgroup path to the kernel cgroup
// id (the kernfs inode number used by bpf_get_current_cgroup_id). It is an
// interface so the drift/degraded contract is testable without a privileged
// host: production uses NewSystemCgroupResolver (the local unified hierarchy)
// and the root identity tests install a fake via SetResolverForTest.
type CgroupResolver interface {
	Resolve(logicalPath string) (uint64, error)
}
