package state

// Internal tests for the pure AttackStoryNode.ComputeNodeDigest method moved in
// Wave 3 / State-Hub S2 (xdr_digest.go).
//
// The three known vectors were generated on the pre-move baseline (S1 HEAD
// 2d2bfb6) against the exact method body from control/xdr_dag.go before it was
// moved, and were re-checked after the move. They pin the canonical string
// layout (prefix, separators, field order, UnixNano, sorted metadata, Digest
// excluded) so a silent contract change cannot hide behind graph tests alone.
// The root facade is covered by control/state_xdr_compat_test.go.

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

func xdrDigestFullNode() AttackStoryNode {
	return AttackStoryNode{
		NodeID: "node-1", Timestamp: time.Unix(1700000000, 123000000).UTC(),
		Sensor: "EXEC", Category: "EXECUTION", EventType: "PROC_EXEC",
		EntityID: "PID:1001", Actor: "UID:1000", Severity: "HIGH",
		Confidence: 90, CausalEdge: "ROOT_CAUSE", CausalParentID: "node-0",
		EventUUID: "uuid-1", Metadata: map[string]string{"b": "2", "a": "1"},
	}
}

func TestAttackStoryNodeComputeNodeDigestKnownVectors(t *testing.T) {
	t.Parallel()
	full := xdrDigestFullNode()
	sparse := AttackStoryNode{
		NodeID: "n", Timestamp: time.Unix(0, 0).UTC(), EventUUID: "u",
	}

	cases := []struct {
		name string
		node AttackStoryNode
		want string
	}{
		{"full", full, "561c1fb842e7e03e678b1eb8043e2727767ca59a9bbf22ceebeeb256e773b12e"},
		{"sparse", sparse, "afb5353fadffdab1f7c437f6d533b7a788e603ffb609b144816bb58acd0d717b"},
		{"zero", AttackStoryNode{}, "15072be81322adad6e1689af4237ac8cf1316cb80b340bc6db07152243bb82fd"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.node.ComputeNodeDigest()
			if got != tc.want {
				t.Errorf("%s digest = %s, want %s", tc.name, got, tc.want)
			}
			if len(got) != 64 {
				t.Errorf("%s digest length = %d, want 64", tc.name, len(got))
			}
			if strings.ToLower(got) != got {
				t.Errorf("%s digest is not lowercase hex: %s", tc.name, got)
			}
			if _, err := hex.DecodeString(got); err != nil {
				t.Errorf("%s digest is not valid hex: %v", tc.name, err)
			}
			// The receiver is a pointer; calling the method on an addressable
			// value and on an explicit pointer must yield the same digest.
			ptr := &tc.node
			if ptr.ComputeNodeDigest() != got {
				t.Errorf("%s digest differs between value and pointer receiver calls", tc.name)
			}
		})
	}

	// Independent re-derivation of the documented canonical input for the full
	// fixture: prefix, field order, "|" separators, UnixNano timestamp, sorted
	// "|k=v" metadata and no Digest field. This pins the layout itself, not just
	// the opaque output bytes.
	canonical := "VGT-XDR-NODE-V1|node-1|1700000000123000000|EXEC|EXECUTION|PROC_EXEC|PID:1001|UID:1000|HIGH|90|ROOT_CAUSE|node-0|uuid-1|a=1|b=2"
	sum := sha256.Sum256([]byte(canonical))
	if want := hex.EncodeToString(sum[:]); full.ComputeNodeDigest() != want {
		t.Errorf("full digest = %s, canonical SHA-256 = %s", full.ComputeNodeDigest(), want)
	}
}

func TestAttackStoryNodeComputeNodeDigestCanonicalAndSensitive(t *testing.T) {
	t.Parallel()
	base := xdrDigestFullNode()
	baseDigest := base.ComputeNodeDigest()
	if baseDigest != "561c1fb842e7e03e678b1eb8043e2727767ca59a9bbf22ceebeeb256e773b12e" {
		t.Fatalf("base digest = %s; fixture changed unexpectedly", baseDigest)
	}

	// Metadata map insertion order must not matter.
	insertedAB := base
	insertedAB.Metadata = map[string]string{}
	insertedAB.Metadata["a"] = "1"
	insertedAB.Metadata["b"] = "2"
	if got := insertedAB.ComputeNodeDigest(); got != baseDigest {
		t.Errorf("metadata insertion order A,B changed the digest: %s", got)
	}
	insertedBA := base
	insertedBA.Metadata = map[string]string{}
	insertedBA.Metadata["b"] = "2"
	insertedBA.Metadata["a"] = "1"
	if got := insertedBA.ComputeNodeDigest(); got != baseDigest {
		t.Errorf("metadata insertion order B,A changed the digest: %s", got)
	}

	// nil and empty metadata are the same canonical input (and both differ from
	// the populated base map, because metadata is part of the digest).
	emptyMap := base
	emptyMap.Metadata = map[string]string{}
	nilMap := base
	nilMap.Metadata = nil
	if emptyMap.ComputeNodeDigest() != nilMap.ComputeNodeDigest() {
		t.Error("nil and empty metadata must hash identically")
	}
	if emptyMap.ComputeNodeDigest() == baseDigest {
		t.Error("dropping the populated metadata must change the digest")
	}
	zero := AttackStoryNode{}
	zeroEmptyMap := AttackStoryNode{Metadata: map[string]string{}}
	if zero.ComputeNodeDigest() != zeroEmptyMap.ComputeNodeDigest() {
		t.Error("zero node with nil vs empty metadata must hash identically")
	}

	// Digest itself is excluded from the canonical input: a node whose Digest
	// was assigned after (or changed) still hashes to the same value.
	withDigest := base
	withDigest.Digest = "sha256:assigned-after-compute"
	if got := withDigest.ComputeNodeDigest(); got != baseDigest {
		t.Errorf("Digest field must not be hashed; got %s", got)
	}

	// Every canonical field is sensitive to a change.
	changes := []struct {
		name   string
		mutate func(*AttackStoryNode)
	}{
		{"NodeID", func(n *AttackStoryNode) { n.NodeID = "node-2" }},
		{"Timestamp seconds", func(n *AttackStoryNode) { n.Timestamp = n.Timestamp.Add(time.Second) }},
		{"Timestamp nanoseconds", func(n *AttackStoryNode) { n.Timestamp = n.Timestamp.Add(time.Nanosecond) }},
		{"Sensor", func(n *AttackStoryNode) { n.Sensor = "NET" }},
		{"Category", func(n *AttackStoryNode) { n.Category = "NETWORK" }},
		{"EventType", func(n *AttackStoryNode) { n.EventType = "NET_CONNECT" }},
		{"EntityID", func(n *AttackStoryNode) { n.EntityID = "PID:1002" }},
		{"Actor", func(n *AttackStoryNode) { n.Actor = "UID:1001" }},
		{"Severity", func(n *AttackStoryNode) { n.Severity = "CRITICAL" }},
		{"Confidence", func(n *AttackStoryNode) { n.Confidence = 91 }},
		{"CausalEdge", func(n *AttackStoryNode) { n.CausalEdge = "FORKED_FROM" }},
		{"CausalParentID", func(n *AttackStoryNode) { n.CausalParentID = "node-9" }},
		{"CausalParentID cleared", func(n *AttackStoryNode) { n.CausalParentID = "" }},
		{"EventUUID", func(n *AttackStoryNode) { n.EventUUID = "uuid-2" }},
		{"Metadata value", func(n *AttackStoryNode) {
			n.Metadata = map[string]string{"a": "1", "b": "999"}
		}},
		{"Metadata key", func(n *AttackStoryNode) {
			n.Metadata = map[string]string{"a": "1", "c": "2"}
		}},
		{"Metadata added", func(n *AttackStoryNode) {
			n.Metadata = map[string]string{"a": "1", "b": "2", "c": "3"}
		}},
		{"Metadata removed", func(n *AttackStoryNode) {
			n.Metadata = map[string]string{"a": "1"}
		}},
	}
	for _, tc := range changes {
		t.Run(tc.name, func(t *testing.T) {
			changed := base
			tc.mutate(&changed)
			got := changed.ComputeNodeDigest()
			if got == baseDigest {
				t.Errorf("changing %s did not change the digest (%s)", tc.name, got)
			}
			if len(got) != 64 {
				t.Errorf("changed %s digest length = %d, want 64", tc.name, len(got))
			}
			if strings.ToLower(got) != got {
				t.Errorf("changed %s digest is not lowercase hex: %s", tc.name, got)
			}
		})
	}

	// Pointer receiver: explicit address and automatic address-of both work and
	// are deterministic across calls.
	pointerDigest := (&base).ComputeNodeDigest()
	if pointerDigest != baseDigest {
		t.Errorf("explicit pointer receiver digest = %s, want %s", pointerDigest, baseDigest)
	}
	if again := base.ComputeNodeDigest(); again != baseDigest {
		t.Errorf("repeated digest = %s, want deterministic %s", again, baseDigest)
	}
}
