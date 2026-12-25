// STATUS: DIAMANT VGT SUPREME
package coreipc

// AP 6.4.1 (F2/F3): shared inode-trust wire contract for the selective
// prevention families. The Go daemon verifies installation-managed executables
// and sends only bounded `dev:ino` identities to the privileged core, which
// owns the kernel maps; no kernel map is written directly from userspace.
//
// The wire types, parser/encoder and the additive prevention command methods
// live here (Layer 2a). The root-side path validation and trust-sync
// orchestration (trustedInodeFromPath, syncBpfGuardTrust, ...) stays in
// xdr_prevention_trust.go and consumes these types through root aliases.

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// KernelTrustInode is one verified `(s_dev, i_ino)` identity plus the resolved
// path (the path stays local and is never sent to the core).
type KernelTrustInode struct {
	Dev  uint32
	Ino  uint64
	Path string
}

// KernelTrustMaxSyncEntries must match the core-side request bound.
const KernelTrustMaxSyncEntries = 64

// KernelTrustStatus is the strictly parsed answer of BPF_GUARD_TRUST_STATUS /
// KERNEL_HOOK_TRUST_STATUS: `enforce=<0|1>:trusted=<n>:epoch=<16 hex>`.
type KernelTrustStatus struct {
	Enforce bool
	Trusted uint64
	Epoch   string
}

// ParseKernelTrustStatus parses and strictly bounds the trust status wire.
func ParseKernelTrustStatus(response string) (KernelTrustStatus, error) {
	if len(response) > 128 || strings.TrimSpace(response) != response || response == "" {
		return KernelTrustStatus{}, errors.New("core returned a malformed trust status")
	}
	parts := strings.Split(response, ":")
	if len(parts) != 3 {
		return KernelTrustStatus{}, errors.New("core returned a malformed trust status")
	}
	enforceText, trustedText, epochText := parts[0], parts[1], parts[2]
	if enforceText != "enforce=0" && enforceText != "enforce=1" {
		return KernelTrustStatus{}, errors.New("core returned an invalid trust enforce bit")
	}
	const trustedPrefix = "trusted="
	if !strings.HasPrefix(trustedText, trustedPrefix) {
		return KernelTrustStatus{}, errors.New("core returned an invalid trust counter")
	}
	trusted, err := strconv.ParseUint(strings.TrimPrefix(trustedText, trustedPrefix), 10, 32)
	if err != nil {
		return KernelTrustStatus{}, errors.New("core returned an invalid trust counter")
	}
	const epochPrefix = "epoch="
	if !strings.HasPrefix(epochText, epochPrefix) || len(strings.TrimPrefix(epochText, epochPrefix)) != 16 {
		return KernelTrustStatus{}, errors.New("core returned an invalid trust epoch")
	}
	epoch := strings.TrimPrefix(epochText, epochPrefix)
	for index := 0; index < len(epoch); index++ {
		character := epoch[index]
		if (character < '0' || character > '9') && (character < 'a' || character > 'f') {
			return KernelTrustStatus{}, errors.New("core returned an invalid trust epoch")
		}
	}
	return KernelTrustStatus{Enforce: enforceText == "enforce=1", Trusted: trusted, Epoch: epoch}, nil
}

// EncodeKernelTrustPair renders one identity in the strict core wire form.
func EncodeKernelTrustPair(inode KernelTrustInode) string {
	return fmt.Sprintf("%08x:%016x", inode.Dev, inode.Ino)
}

// EncodeKernelTrustSyncPayload renders a bounded comma list (max 64 entries).
func EncodeKernelTrustSyncPayload(inodes []KernelTrustInode) (string, error) {
	if len(inodes) == 0 {
		return "", errors.New("trust sync requires at least one verified inode")
	}
	if len(inodes) > KernelTrustMaxSyncEntries {
		return "", fmt.Errorf("trust sync payload exceeds %d entries", KernelTrustMaxSyncEntries)
	}
	parts := make([]string, 0, len(inodes))
	for _, inode := range inodes {
		if inode.Dev == 0 || inode.Ino == 0 {
			return "", errors.New("trust sync refuses a zero dev/ino identity")
		}
		parts = append(parts, EncodeKernelTrustPair(inode))
	}
	return strings.Join(parts, ","), nil
}

// BpfGuardTrustClear empties the core-side trusted-loader map.
func (c *Client) BpfGuardTrustClear() error {
	response, err := c.bpfGuardCommand("BPF_GUARD_TRUST_CLEAR")
	if err != nil {
		return err
	}
	if response != "cleared" {
		return errors.New("core returned an unexpected BPF trust-clear answer")
	}
	return nil
}

// BpfGuardTrustSync sends one bounded verified-loader batch.
func (c *Client) BpfGuardTrustSync(inodes []KernelTrustInode) error {
	payload, err := EncodeKernelTrustSyncPayload(inodes)
	if err != nil {
		return err
	}
	response, err := c.bpfGuardCommand("BPF_GUARD_TRUST_SYNC", payload)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(response, "synced:") {
		return errors.New("core returned an unexpected BPF trust-sync answer")
	}
	return nil
}

// BpfGuardEnforceSet toggles the additive prevention bit.
func (c *Client) BpfGuardEnforceSet(enforce bool) error {
	value := "0"
	if enforce {
		value = "1"
	}
	response, err := c.bpfGuardCommand("BPF_GUARD_ENFORCE_SET", value)
	if err != nil {
		return err
	}
	if enforce && response != "enforce" || !enforce && response != "observe" {
		return errors.New("core returned an unexpected BPF enforce answer")
	}
	return nil
}

// BpfGuardTrustStatus reads the separate additive trust status (old strict
// BPF_GUARD_STATUS keeps its exact ten-field format).
func (c *Client) BpfGuardTrustStatus() (KernelTrustStatus, error) {
	response, err := c.bpfGuardCommand("BPF_GUARD_TRUST_STATUS")
	if err != nil {
		return KernelTrustStatus{}, err
	}
	return ParseKernelTrustStatus(response)
}

// KernelHookTrustClear empties the core-side trusted-worker map.
func (c *Client) KernelHookTrustClear() error {
	response, err := c.kernelHookCommand("KERNEL_HOOK_TRUST_CLEAR")
	if err != nil {
		return err
	}
	if response != "cleared" {
		return errors.New("core returned an unexpected io_uring trust-clear answer")
	}
	return nil
}

// KernelHookTrustSync sends one bounded verified-worker batch.
func (c *Client) KernelHookTrustSync(inodes []KernelTrustInode) error {
	payload, err := EncodeKernelTrustSyncPayload(inodes)
	if err != nil {
		return err
	}
	response, err := c.kernelHookCommand("KERNEL_HOOK_TRUST_SYNC", payload)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(response, "synced:") {
		return errors.New("core returned an unexpected io_uring trust-sync answer")
	}
	return nil
}

// KernelHookEnforceSet toggles the additive io_uring prevention flag.
func (c *Client) KernelHookEnforceSet(enforce bool) error {
	value := "0"
	if enforce {
		value = "1"
	}
	response, err := c.kernelHookCommand("KERNEL_HOOK_ENFORCE_SET", value)
	if err != nil {
		return err
	}
	if (enforce && response != "enforce") || (!enforce && response != "observe") {
		return errors.New("core returned an unexpected io_uring enforce answer")
	}
	return nil
}

// KernelHookTrustStatus reads the separate additive trust status.
func (c *Client) KernelHookTrustStatus() (KernelTrustStatus, error) {
	response, err := c.kernelHookCommand("KERNEL_HOOK_TRUST_STATUS")
	if err != nil {
		return KernelTrustStatus{}, err
	}
	return ParseKernelTrustStatus(response)
}
