// STATUS: DIAMANT VGT SUPREME
//
// Attack-story node digest, Wave 3/State-Hub S2 (Layer 2c).
//
// The canonical digest is pure: it depends only on the exported AttackStoryNode
// fields, never on the graph, a lock or an engine. AttackStoryGraph and
// IncidentCorrelator stay in the root composition and reach this method through
// the AttackStoryNode alias in control/state_compat.go.
package state

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
)

// ComputeNodeDigest calculates an invariant SHA-256 digest over the canonical node fields.
func (n *AttackStoryNode) ComputeNodeDigest() string {
	hasher := sha256.New()
	hasher.Write([]byte("VGT-XDR-NODE-V1|"))
	hasher.Write([]byte(n.NodeID + "|"))
	hasher.Write([]byte(fmt.Sprintf("%d|", n.Timestamp.UnixNano())))
	hasher.Write([]byte(n.Sensor + "|"))
	hasher.Write([]byte(n.Category + "|"))
	hasher.Write([]byte(n.EventType + "|"))
	hasher.Write([]byte(n.EntityID + "|"))
	hasher.Write([]byte(n.Actor + "|"))
	hasher.Write([]byte(n.Severity + "|"))
	hasher.Write([]byte(fmt.Sprintf("%d|", n.Confidence)))
	hasher.Write([]byte(n.CausalEdge + "|"))
	hasher.Write([]byte(n.CausalParentID + "|"))
	hasher.Write([]byte(n.EventUUID))

	if len(n.Metadata) > 0 {
		keys := make([]string, 0, len(n.Metadata))
		for k := range n.Metadata {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			hasher.Write([]byte(fmt.Sprintf("|%s=%s", k, n.Metadata[k])))
		}
	}
	return hex.EncodeToString(hasher.Sum(nil))
}
