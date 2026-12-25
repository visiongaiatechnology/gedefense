// STATUS: DIAMANT VGT SUPREME
//
// Gaia Cells status contracts, Wave 3/State-Hub S3a (Layer 2c).
//
// The two Gaia Cells DTOs moved verbatim from the root composition
// (control/cells.go), including the existing field comments. Field names, JSON
// tags, field order and omitempty are unchanged; they carry no methods, no
// unexported fields and no type dependency beyond time.Time. The historical
// package-main names stay type aliases in control/cells.go itself (alias anchor
// A): one struct, byte-identical JSON wire format, no copy. GaiaCellsAdapter,
// the local cell registry, validation, cloning and all cell helpers stay in the
// root composition.
package state

import "time"

type GaiaCell struct {
	Version      int       `json:"version"`
	UUID         string    `json:"uuid"`
	Label        string    `json:"label"`
	Profile      string    `json:"profile"`
	Class        string    `json:"class"`
	CgroupPath   string    `json:"cgroup_path"`
	CgroupID     uint64    `json:"cgroup_id"`
	PolicyDigest string    `json:"policy_digest"`
	Generation   uint64    `json:"generation"`
	State        string    `json:"state"`
	NetworkState string    `json:"network_state"`
	ObservedAt   time.Time `json:"observed_at"`
}

type GaiaCellsStatus struct {
	Enabled      bool   `json:"enabled"`
	Healthy      bool   `json:"healthy"`
	Availability string `json:"availability"`
	// Mode distinguishes the two sanctioned substrates: "external" is the Gaia
	// Cells runtime, "local" is the bounded cgroup-v2 registry this control plane
	// can operate without AstraeaOS. "disabled" is an operator decision.
	Mode string `json:"mode,omitempty"`
	// PlatformSupported reports whether this host offers any cell substrate at
	// all. False is a platform fact, not a failure: the module is not red on a
	// host without the runtime, it simply has nothing to manage.
	PlatformSupported bool       `json:"platform_supported"`
	Fallback          string     `json:"fallback,omitempty"`
	Reason            string     `json:"reason,omitempty"`
	Socket            string     `json:"socket"`
	GeneratedAt       time.Time  `json:"generated_at"`
	Cells             []GaiaCell `json:"cells"`
	Error             string     `json:"error,omitempty"`
}
