// STATUS: DIAMANT VGT SUPREME
package main

// AP 6.4.1 (F2/F3): additive IPC command surface for the selective prevention
// trust maps and enforce bits. The existing strict status/event formats stay
// untouched; a pre-6.4.1 core answers "unknown command" and the control plane
// keeps the observe-only behavior.

import (
	"errors"
	"strings"
)

// BpfGuardTrustClear empties the core-side trusted-loader map.
func (c *CoreClient) BpfGuardTrustClear() error {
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
func (c *CoreClient) BpfGuardTrustSync(inodes []kernelTrustInode) error {
	payload, err := encodeKernelTrustSyncPayload(inodes)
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
func (c *CoreClient) BpfGuardEnforceSet(enforce bool) error {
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
func (c *CoreClient) BpfGuardTrustStatus() (kernelTrustStatus, error) {
	response, err := c.bpfGuardCommand("BPF_GUARD_TRUST_STATUS")
	if err != nil {
		return kernelTrustStatus{}, err
	}
	return parseKernelTrustStatus(response)
}

// KernelHookTrustClear empties the core-side trusted-worker map.
func (c *CoreClient) KernelHookTrustClear() error {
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
func (c *CoreClient) KernelHookTrustSync(inodes []kernelTrustInode) error {
	payload, err := encodeKernelTrustSyncPayload(inodes)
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
func (c *CoreClient) KernelHookEnforceSet(enforce bool) error {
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
func (c *CoreClient) KernelHookTrustStatus() (kernelTrustStatus, error) {
	response, err := c.kernelHookCommand("KERNEL_HOOK_TRUST_STATUS")
	if err != nil {
		return kernelTrustStatus{}, err
	}
	return parseKernelTrustStatus(response)
}
