// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package styx

// EdgeEgressAttempted is the causal-edge label for an outbound egress attempt
// that the StyX engines attach to their attack-story nodes. The value is
// identical to the root constant in control/xdr_dag.go; the Layer-3 package
// mirrors it locally instead of importing the composition root, and
// control/styx_compat_test.go pins both spellings to the same string.
const EdgeEgressAttempted = "EGRESS_ATTEMPTED"
