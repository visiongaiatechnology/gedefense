// STATUS: DIAMANT VGT SUPREME
//
// GF-004 (Welle 7): startup self-heal for persisted blocks that target the
// host itself.
//
// A block on one of the host's own interface addresses (IPv4 or IPv6) or on
// loopback can never be a legitimate enforcement decision: it would cut the
// host off from its own services. The previous process could persist such a
// block (the GF-004 wp-cron self-ban). Because the privileged core refuses
// private/reserved targets on the retention path, the next startup could not
// verify the signed enforcement policy and stayed degraded/unverified until an
// operator removed the block by hand and restarted the control plane.
//
// Self-heal removes exactly those persisted self-blocks before the release
// controller verifies the kernel policy. Foreign blocks are never touched.
// Every removal is confirmed with the kernel first (the containment delete is
// idempotent), then removed from state, audited as KINETIC.SELF_BLOCK_HEALED,
// and the remaining policy is persisted by the existing startup path. When the
// kernel cannot confirm the removal the block is left in place and the error
// is surfaced, so the release gate keeps failing closed instead of claiming a
// verified state it could not establish.
package main

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

const (
	selfBlockHealedKind        = "KINETIC.SELF_BLOCK_HEALED"
	selfBlockHealSkippedKind   = "KINETIC.SELF_BLOCK_HEAL_SKIPPED"
	selfBlockHealFailedKind    = "KINETIC.SELF_BLOCK_HEAL_FAILED"
	selfBlockHealEventSource   = "self-heal"
	selfBlockHealFailurePrefix = "persisted self-block"
)

// healPersistedSelfBlocks removes every persisted block whose target overlaps a
// host-self address (all interface addresses, IPv4 + IPv6, and loopback) from
// state. The kernel removal is verified before the state entry is dropped.
//
// The address classification is fail-closed: when the local address set cannot
// be established, or a target cannot be parsed, the block is left untouched and
// a warning event is recorded. Only an unconfirmed kernel removal is returned
// as an error; the caller must then keep the release gate closed.
func healPersistedSelfBlocks(state *State, core networkBlockCore, now time.Time) ([]BlockEntry, error) {
	if state == nil {
		return nil, errors.New("startup self-block heal requires state")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	blocks := state.BlocksSnapshot()
	if len(blocks) == 0 {
		return nil, nil
	}
	var healed []BlockEntry
	var kernelErrs []error
	for _, block := range blocks {
		self, matched, matchErr := selfIPGuardMatch(block.Target)
		if matchErr != nil {
			// Unknown is not a licence to delete. The block stays; if it really
			// is a self-block, the normal kernel verification below still fails
			// closed rather than enforcing it.
			state.AddEvent(Event{
				Time: now, Severity: "warning", Kind: selfBlockHealSkippedKind, Source: selfBlockHealEventSource,
				Message: fmt.Sprintf("Persisted block %s was left in place: local address classification unavailable (fail-closed): %v", block.Target, matchErr),
				Target:  block.Target,
			})
			continue
		}
		if !self {
			continue
		}
		if err := removeBlockFromKernel(core, block.Target); err != nil {
			kernelErrs = append(kernelErrs, fmt.Errorf("%s %s: kernel removal could not be confirmed: %w", selfBlockHealFailurePrefix, block.Target, err))
			continue
		}
		removed, ok := state.RemoveBlockByID(block.ID)
		if !ok {
			// The entry disappeared between the snapshot and the removal. The
			// kernel deletion above is idempotent, so there is nothing left to
			// remove or audit from this pass.
			continue
		}
		healed = append(healed, removed)
		state.AddEvent(Event{
			Time: now, Severity: "high", Kind: selfBlockHealedKind, Source: selfBlockHealEventSource,
			Message: fmt.Sprintf("Self-heal removed persisted self-block %s (matched local address %s; source=%s; reason=%s): a host must never enforce a block against its own address", removed.Target, matched, removed.Source, removed.Reason),
			Target:  removed.Target,
		})
	}
	return healed, errors.Join(kernelErrs...)
}

// removeBlockFromKernel confirms the kernel no longer enforces the target.
// Automatic blocks are applied through CONTAIN_ADD/CONTAIN_DEL, so the same
// idempotent containment delete is the primary primitive. When the containment
// parser refuses a target (loopback, or a broad network), that target can never
// have been inserted through the containment path; DEL is tried as a best-effort
// cleanup for a legacy ADD-created entry. A transport or core-unavailable error
// is never treated as a successful removal.
func removeBlockFromKernel(core networkBlockCore, target string) error {
	if core == nil {
		return errors.New("kernel core is unavailable")
	}
	containErr := coreDeleteContainment(core, target)
	if containErr == nil {
		return nil
	}
	if !isCoreTargetRejection(containErr) {
		return containErr
	}
	// A single address (or narrow CIDR) that is not loopback, link-local or
	// otherwise outside the containment parser's accepted space can always be
	// removed through CONTAIN_DEL. If that well-formed command is still
	// refused, the kernel state is ambiguous (for example a backend rejection,
	// not a parser verdict on an impossible target): fail closed instead of
	// assuming the rule is gone.
	if selfBlockContainmentEligible(target) && !isCoreUnknownCommand(containErr) {
		return containErr
	}
	// Loopback, link-local and broad networks can never have been inserted by
	// the containment path; an older core without CONTAIN_DEL is handled by the
	// same legacy fallback. A parser refusal of DEL too means no permitted
	// kernel entry for the target can exist.
	if delErr := core.Delete(target); delErr == nil {
		return nil
	} else if !isCoreTargetRejection(delErr) {
		return delErr
	}
	return nil
}

// selfBlockContainmentEligible mirrors the containment parser's address-space
// shape for the purpose of trusting a CONTAIN_DEL refusal: narrow unicast
// targets (v4 /24-/32, v6 /64-/128) outside loopback/link-local/multicast are
// removable through CONTAIN_DEL, so a refusal is an unverified state.
func selfBlockContainmentEligible(target string) bool {
	ip, network, err := net.ParseCIDR(target)
	if err != nil {
		return false
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	ones, bits := network.Mask.Size()
	return (bits == 32 && ones >= 24) || (bits == 128 && ones >= 64)
}

func isCoreTargetRejection(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "core rejected command") ||
		strings.Contains(message, "unknown command") ||
		strings.Contains(message, "unsupported command")
}

func isCoreUnknownCommand(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "unknown command") ||
		strings.Contains(message, "unsupported command")
}
