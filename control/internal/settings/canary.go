// Code extracted from control package main (Welle 2B: internal/settings).
package settings

import (
	"time"
)

type CanaryType string

const (
	CanarySSHKey    CanaryType = "SSH_KEY"
	CanaryCloudCred CanaryType = "CLOUD_CRED"
	CanaryShadow    CanaryType = "SHADOW_BAK"
	CanaryDotEnv    CanaryType = "DOTENV"
)

// CanaryToken defines an authentic decoy deployed to trap unauthorized host access.
type CanaryToken struct {
	ID               string     `json:"id"`
	Path             string     `json:"path"`
	Type             CanaryType `json:"type"`
	CreatedAt        time.Time  `json:"created_at"`
	PayloadSignature string     `json:"payload_signature"`
	OwnerUID         uint32     `json:"owner_uid"`
	FileMode         uint32     `json:"file_mode"`
}

// CanaryDeployer deploys one decoy through a privileged transport. Production
// wires the Rust core (root) here; tests and non-privileged runtimes leave the
// hook unset, in which case the historical local deployment path is used.
type CanaryDeployer interface {
	DeployCanary(path string, canaryType CanaryType, ownerUID uint32, mode uint32, content []byte) error
}

// CanaryRemover removes one decoy through the same privileged transport.
type CanaryRemover interface {
	RemoveCanary(path string) error
}

// CanaryInventory is the operator-facing view of the enrolled decoy grid.
type CanaryInventory struct {
	Path      string `json:"path"`
	Type      string `json:"type"`
	TokenID   string `json:"token_id"`
	CreatedAt string `json:"created_at"`
	OwnerUID  uint32 `json:"owner_uid"`
	FileMode  uint32 `json:"file_mode"`
}
