// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package gaiacells

// Gaia Cells adapter.
//
// Welle 3D-3 (S4d): moved from control/cells.go and split into adapter.go,
// wire.go and validate.go so no production file exceeds the VGT 500-line rule.
// The adapter owns the versioned runtime protocol, the key load, the local
// cgroup-v2 registry fallback and the per-cell network lease. Behaviour, cache
// lifetime, error texts and JSON field layout are unchanged.

import (
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	"github.com/visiongaiatechnology/gedefense/control/internal/secguard"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// GaiaCell and GaiaCellsStatus are State-owned DTOs (S3a). The aliases keep
// the engine source and its moved tests on the historical names.
type GaiaCell = state.GaiaCell
type GaiaCellsStatus = state.GaiaCellsStatus

const (
	cellProtocol         = "VGTGC1"
	cellMaxMessageBytes  = 64 << 10
	cellMaxCount         = 4096
	cellClockWindow      = 30 * time.Second
	cellIdentityVersion  = 1
	cellRuntimeRootUID   = 0
	cellPolicyDigestSize = 64
	cellNetworkLeaseTTL  = 15
	cellNetworkBatchMax  = 64
)

var networkLeasedCellProfiles = map[string]struct{}{
	"browser": {}, "desktop-online": {}, "gaiacom": {}, "gedefense-ui": {},
}

type Adapter struct {
	mu         sync.Mutex
	cfg        config.CellsConfig
	key        []byte
	keyErr     error
	now        func() time.Time
	dial       func(string, time.Duration) (net.Conn, error)
	verifyPeer func(net.Conn) error
	local      localCellRegistry
	last       GaiaCellsStatus
	expires    time.Time
}

func NewAdapter(cfg config.CellsConfig) *Adapter {
	adapter := &Adapter{
		cfg: cfg, now: func() time.Time { return time.Now().UTC() },
		dial: func(path string, timeout time.Duration) (net.Conn, error) {
			return net.DialTimeout("unix", path, timeout)
		},
		verifyPeer: verifyGaiaCellsPeer,
		local:      newLocalCellRegistry(defaultLocalCellsRoot),
	}
	if cfg.Enabled {
		adapter.key, adapter.keyErr = loadGaiaCellsKey(cfg.AuthKeyFile)
	}
	return adapter
}

func loadGaiaCellsKey(path string) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("Gaia Cells authentication key path must be absolute")
	}
	if err := secguard.RejectSymlink(path); err != nil {
		return nil, err
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() {
		return nil, errors.New("Gaia Cells authentication key must be a regular file")
	}
	mode := info.Mode().Perm()
	production := stat.Uid == 0 && stat.Gid == uint32(os.Getegid()) && mode == 0o640
	local := stat.Uid == uint32(os.Geteuid()) && mode == 0o600
	if !production && !local {
		return nil, errors.New("Gaia Cells authentication key ownership or mode is invalid")
	}
	key, err := io.ReadAll(io.LimitReader(file, 33))
	if err != nil {
		return nil, err
	}
	if len(key) != 32 {
		return nil, errors.New("Gaia Cells authentication key must contain exactly 32 bytes")
	}
	return append([]byte(nil), key...), nil
}

func (a *Adapter) Status(force bool) GaiaCellsStatus {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	if !force && now.Before(a.expires) {
		return cloneGaiaCellsStatus(a.last)
	}
	status := GaiaCellsStatus{
		Enabled: a.cfg.Enabled, Mode: "external", Socket: a.cfg.Socket, GeneratedAt: now,
		Cells: []GaiaCell{}, PlatformSupported: a.local.available(),
	}
	if a.local.available() {
		status.Fallback = "local-cgroup-v2"
	}
	switch {
	case !a.cfg.Enabled:
		status.Mode = "disabled"
		status.Availability = "disabled"
		status.Reason = "Gaia Cells integration is disabled by configuration"
		if a.local.available() {
			status.Reason += "; a local cgroup v2 cell registry is available and can be managed by enabling cells"
		}
	default:
		var cells []GaiaCell
		var err error
		if a.keyErr != nil {
			err = a.keyErr
		} else {
			cells, err = a.listLocked()
		}
		if err == nil {
			status.Healthy = true
			status.Availability = "online"
			status.Cells = cells
			break
		}
		if a.local.available() && (errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) || a.keyErr != nil) {
			localCells, localErr := a.local.list()
			if localErr == nil {
				status.Healthy = true
				status.Availability = "local_registry"
				status.Mode = "local"
				status.PlatformSupported = true
				status.Cells = localCells
				status.Reason = "the Gaia Cells runtime is not installed on this host; the local cgroup v2 cell registry is active"
				break
			}
			status.Availability = "runtime_unavailable"
			status.Error = "local Gaia Cells registry verification failed"
			status.Reason = boundedCellsReason(localErr.Error())
			break
		}
		if a.keyErr != nil && localSocketPresent(a.cfg.Socket) {
			status.Availability = "authentication_unavailable"
			status.Error = "Gaia Cells authentication is unavailable"
			status.Reason = "the runtime control socket exists but its authentication key is missing or invalid"
			break
		}
		if a.keyErr != nil || errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) {
			status.Availability = "platform_unsupported"
			status.Reason = "no Gaia Cells runtime control socket and no local cgroup v2 cell registry exist on this host"
			break
		}
		status.Availability = "runtime_unavailable"
		status.Error = "Gaia Cells runtime verification failed"
		status.Reason = "the Gaia Cells runtime answered incorrectly or failed authentication"
	}
	a.last = cloneGaiaCellsStatus(status)
	a.expires = now.Add(5 * time.Second)
	return status
}

func (a *Adapter) List() ([]GaiaCell, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.cfg.Enabled {
		return nil, errors.New("Gaia Cells integration is disabled")
	}
	if a.keyErr == nil {
		cells, err := a.listLocked()
		if err == nil {
			return cells, nil
		}
		if !(errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED)) {
			return nil, err
		}
	}
	if a.local.available() {
		return a.local.list()
	}
	if a.keyErr != nil {
		return nil, a.keyErr
	}
	return nil, os.ErrNotExist
}

func (a *Adapter) listLocked() ([]GaiaCell, error) {
	var cells []GaiaCell
	if err := a.commandLocked("LIST", struct{}{}, &cells); err != nil {
		return nil, err
	}
	if len(cells) > cellMaxCount {
		return nil, errors.New("Gaia Cells runtime exceeded cell count boundary")
	}
	seen := make(map[string]struct{}, len(cells))
	for index := range cells {
		if err := validateGaiaCell(cells[index]); err != nil {
			return nil, err
		}
		key := cells[index].UUID + ":" + strconv.FormatUint(cells[index].Generation, 10)
		if _, exists := seen[key]; exists {
			return nil, errors.New("Gaia Cells runtime returned duplicate identity")
		}
		seen[key] = struct{}{}
	}
	if err := a.authorizeNetworkLocked(cells); err != nil {
		return nil, err
	}
	return cells, nil
}

func (a *Adapter) authorizeNetworkLocked(cells []GaiaCell) error {
	type identity struct {
		UUID         string `json:"uuid"`
		Generation   uint64 `json:"generation"`
		CgroupID     uint64 `json:"cgroup_id"`
		PolicyDigest string `json:"policy_digest"`
	}
	identities := make([]identity, 0, len(cells))
	for _, cell := range cells {
		if _, allowed := networkLeasedCellProfiles[cell.Profile]; !allowed || cell.State != "running" ||
			(cell.NetworkState != "guarded" && cell.NetworkState != "normal") {
			continue
		}
		identities = append(identities, identity{UUID: cell.UUID, Generation: cell.Generation,
			CgroupID: cell.CgroupID, PolicyDigest: cell.PolicyDigest})
	}
	for offset := 0; offset < len(identities); offset += cellNetworkBatchMax {
		end := offset + cellNetworkBatchMax
		if end > len(identities) {
			end = len(identities)
		}
		payload := struct {
			TTLSeconds uint64     `json:"ttl_seconds"`
			Cells      []identity `json:"cells"`
		}{TTLSeconds: cellNetworkLeaseTTL, Cells: identities[offset:end]}
		var response struct {
			Result string `json:"result"`
			Count  int    `json:"count"`
		}
		if err := a.commandLocked("AUTHORIZE_NETWORK", payload, &response); err != nil {
			return err
		}
		if response.Result != "applied" || response.Count != end-offset {
			return errors.New("Gaia Cells runtime returned an invalid network lease result")
		}
	}
	return nil
}

func (a *Adapter) Action(
	command, uuid string,
	generation uint64,
	cgroupID uint64,
) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.cfg.Enabled {
		return errors.New("Gaia Cells integration is disabled")
	}
	if !validCellUUID(uuid) || generation == 0 || cgroupID == 0 {
		return errors.New("Gaia Cell action identity is invalid")
	}
	switch command {
	case "FREEZE", "UNFREEZE", "REVOKE_NETWORK", "RESTORE_NETWORK", "SNAPSHOT_EVIDENCE":
	default:
		return errors.New("Gaia Cell action is not allowlisted")
	}
	// A cell from the local cgroup v2 registry is operated locally; the runtime
	// cannot see it and the local registry does not need the runtime key.
	if a.local.available() && a.local.owns(uuid) {
		if err := a.local.action(command, uuid, generation, cgroupID); err != nil {
			return err
		}
		a.expires = time.Time{}
		return nil
	}
	if a.keyErr != nil {
		return errors.New("Gaia Cells runtime is unavailable")
	}
	payload := struct {
		UUID       string `json:"uuid"`
		Generation uint64 `json:"generation"`
		CgroupID   uint64 `json:"cgroup_id"`
	}{UUID: uuid, Generation: generation, CgroupID: cgroupID}
	var response struct {
		Result string `json:"result"`
	}
	if err := a.commandLocked(command, payload, &response); err != nil {
		return err
	}
	if response.Result != "applied" {
		return errors.New("Gaia Cells runtime returned an invalid action state")
	}
	a.expires = time.Time{}
	return nil
}

func cloneGaiaCellsStatus(status GaiaCellsStatus) GaiaCellsStatus {
	status.Cells = append([]GaiaCell(nil), status.Cells...)
	return status
}

func boundedCellsReason(reason string) string {
	const max = 200
	reason = strings.TrimSpace(reason)
	if len(reason) > max {
		return reason[:max]
	}
	return reason
}

// localSocketPresent reports whether the external runtime socket exists without
// connecting to it, so a missing installation is reported as a platform fact
// while an installed-but-unauthenticated runtime keeps its authentication error.
func localSocketPresent(path string) bool {
	if strings.TrimSpace(path) == "" {
		return false
	}
	info, err := os.Lstat(path)
	return err == nil && info.Mode()&os.ModeSocket != 0
}
