package testmode

import (
	"fmt"
	"strings"
)

// TransitionAudit is the evidence payload for an operator-visible activation,
// update or deactivation of the test mode. Emit is false when the update does
// not change the active test-mode policy and therefore must not be audited.
type TransitionAudit struct {
	Event    string
	Severity string
	Message  string
	Target   string
	Action   string
	Emit     bool
}

// AuditTransition classifies an update from previous to updated. The strings
// are the historical operator-visible audit texts; the caller remains
// responsible for resetting the expiry notice before applying an enabled
// document and for writing the evidence/event record.
func AuditTransition(previous, updated *Settings) TransitionAudit {
	prevOn := previous != nil && previous.Enabled
	nextOn := updated != nil && updated.Enabled
	if nextOn {
		changed := !prevOn || previous.ExpiresAt != updated.ExpiresAt ||
			previous.SuppressKineticBans != updated.SuppressKineticBans ||
			previous.SuppressXDRIPBans != updated.SuppressXDRIPBans ||
			previous.Reason != updated.Reason ||
			strings.Join(previous.AllowedCIDRs, ",") != strings.Join(updated.AllowedCIDRs, ",")
		if !changed {
			return TransitionAudit{}
		}
		cidrs := strings.Join(updated.AllowedCIDRs, ",")
		return TransitionAudit{
			Event:    EventEnabled,
			Severity: "high",
			Message: fmt.Sprintf("Test mode activated/updated (block_without_ban): CIDRs=%s expires_at=%s kinetic=%t xdr=%t",
				cidrs, updated.ExpiresAt, updated.SuppressKineticBans, updated.SuppressXDRIPBans),
			Target: cidrs,
			Action: "enabled",
			Emit:   true,
		}
	}
	if prevOn {
		return TransitionAudit{
			Event:    EventDisabled,
			Severity: "high",
			Message:  "Test mode deactivated; normal persistent IP-ban enforcement is active",
			Target:   strings.Join(previous.AllowedCIDRs, ","),
			Action:   "disabled",
			Emit:     true,
		}
	}
	return TransitionAudit{}
}
