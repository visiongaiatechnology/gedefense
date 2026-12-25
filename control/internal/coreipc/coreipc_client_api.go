// STATUS: DIAMANT VGT SUPREME
package coreipc

// Small exported client API used by the root compatibility facade and by
// callers that legitimately need to inspect or construct the transport client.
// These functions do not relax protocol, MAC, nonce or framing checks.

import (
	"fmt"
	"time"
)

// DomainValidators bundles the root-owned policy validators that the IPC layer
// must apply before crossing the privileged boundary. The composition root
// injects the same functions the previous package-main client used; nil entries
// fail closed. Set once at construction, never mutated afterwards.
type DomainValidators struct {
	// QuarantinePath applies the immutable built-in quarantine path boundary
	// (validateQuarantinePathBuiltin in package main).
	QuarantinePath func(string) error
	// HardeningState validates one persistent hardening profile state
	// (validHardeningState in package main, bound to the shipped sysctl catalogue).
	HardeningState func(string) bool
	// TitanExecPath enforces the canonical wire path contract of the TitanExec
	// gateway (titanExecCanonicalPath in titan_exec_settings.go).
	TitanExecPath func(string) (string, error)
}

// SetDomainValidators installs the root-owned validators. It is called exactly
// once by NewCoreClient before the client is published to other goroutines.
func (c *Client) SetDomainValidators(validators DomainValidators) {
	if c == nil {
		return
	}
	c.quarantinePathValidator = validators.QuarantinePath
	c.hardeningStateValidator = validators.HardeningState
	c.titanPathCanonicalizer = validators.TitanExecPath
}

// NewClient constructs a VGT4 client from already-loaded key material. The key
// slice is copied so later mutations of the caller's buffer cannot change the
// authenticated channel key. NewCoreClient is the file-backed constructor.
func NewClient(socket string, key []byte, timeout time.Duration) *Client {
	client := &Client{socket: socket, key: append([]byte(nil), key...)}
	client.timeoutNanos.Store(int64(timeout))
	return client
}

// Key returns a copy of the shared IPC key. The copy keeps callers (notably
// authenticated test harnesses that sign core responses) from mutating the
// live channel key. The value is secret key material and must never be logged.
func (c *Client) Key() []byte {
	if c == nil {
		return nil
	}
	return append([]byte(nil), c.key...)
}

// SetPeerPID records the kernel-verified SO_PEERCRED peer PID explicitly.
// Production commands update it from the socket credentials; test harnesses
// and callers that observed the PID out of band use this setter.
func (c *Client) SetPeerPID(pid int) {
	if c == nil {
		return
	}
	c.peerPID.Store(int64(pid))
}

// Command issues one authenticated VGT4 command after the same field and arity
// validation as every Client method. It exists for the few remaining root
// adapters whose receiver methods did not move with Welle 2A; new code belongs
// in this package.
func (c *Client) Command(parts ...string) (string, error) {
	return c.command(parts...)
}

// Deadline returns the currently configured command deadline, including the
// 2s default used when no administrable timeout was published.
func (c *Client) Deadline() time.Duration {
	if c == nil {
		return 2 * time.Second
	}
	return c.deadline()
}

// SetTimeout republishes the core IPC deadline. The client reads it on every
// call, so a revision takes effect on the next command.
func (c *Client) SetTimeout(timeout time.Duration) error {
	if c == nil {
		return nil
	}
	if timeout < 100*time.Millisecond || timeout > time.Minute {
		return fmt.Errorf("core request timeout is outside the permitted range")
	}
	c.timeoutNanos.Store(int64(timeout))
	return nil
}

// TitanExecCommand issues one TITAN_EXEC_* command with the capability-missing
// classification of the family. It is used by the root TitanExec path adapters
// that still depend on the canonical-path helper in titan_exec_settings.go.
func (c *Client) TitanExecCommand(parts ...string) (string, error) {
	return c.titanExecCommand(parts...)
}
