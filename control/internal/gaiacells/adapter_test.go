// STATUS: DIAMANT VGT SUPREME
//go:build linux

package gaiacells

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	"github.com/visiongaiatechnology/gedefense/control/internal/coreipc"
	"github.com/visiongaiatechnology/gedefense/control/internal/evidence"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

type mockCellRuntime struct {
	mu             sync.Mutex
	cell           GaiaCell
	key            []byte
	authorizations int
}

func startMockCellRuntime(
	t *testing.T,
) (*Adapter, *mockCellRuntime, func()) {
	t.Helper()
	dir := t.TempDir()
	key := bytes.Repeat([]byte{0x52}, 32)
	keyPath := filepath.Join(dir, "cells.key")
	if err := os.WriteFile(keyPath, key, 0o600); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "cells.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	runtime := &mockCellRuntime{
		key: key,
		cell: GaiaCell{
			Version: 1, UUID: "01234567-89ab-cdef-0123-456789abcdef",
			Label: "Browser", Profile: "browser", Class: "application",
			CgroupPath: "/sys/fs/cgroup/gaia-cells/browser", CgroupID: 4815,
			PolicyDigest: strings.Repeat("ab", 32), Generation: 7,
			State: "running", NetworkState: "guarded",
			ObservedAt: time.Unix(1_700_000_000, 0).UTC(),
		},
	}
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			connection, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			runtime.handle(connection)
		}
	}()
	adapter := NewAdapter(config.CellsConfig{
		Enabled: true, Socket: socket, AuthKeyFile: keyPath,
		RequestTimeoutMillis: 1000,
	})
	adapter.verifyPeer = func(net.Conn) error { return nil }
	cleanup := func() {
		_ = listener.Close()
		<-stopped
	}
	return adapter, runtime, cleanup
}

func (runtime *mockCellRuntime) handle(connection net.Conn) {
	defer connection.Close()
	line, err := bufio.NewReader(connection).ReadBytes('\n')
	if err != nil {
		return
	}
	var request cellWireRequest
	if json.Unmarshal(bytes.TrimSpace(line), &request) != nil {
		return
	}
	want := coreipc.CoreMAC(
		runtime.key, request.Version, strconv.FormatInt(request.Timestamp, 10),
		request.Nonce, request.Command, request.Payload,
	)
	if !constantTimeBytesEqual([]byte(want), []byte(request.MAC)) {
		return
	}
	runtime.mu.Lock()
	var payload any
	status := "OK"
	switch request.Command {
	case "LIST":
		payload = []GaiaCell{runtime.cell}
	case "AUTHORIZE_NETWORK":
		decoded, decodeErr := base64.RawURLEncoding.DecodeString(request.Payload)
		var leaseRequest struct {
			TTLSeconds uint64 `json:"ttl_seconds"`
			Cells      []struct {
				UUID string `json:"uuid"`
			} `json:"cells"`
		}
		if decodeErr != nil || json.Unmarshal(decoded, &leaseRequest) != nil || leaseRequest.TTLSeconds != cellNetworkLeaseTTL ||
			len(leaseRequest.Cells) != 1 || leaseRequest.Cells[0].UUID != runtime.cell.UUID {
			status = "ERR"
			payload = map[string]string{"error": "rejected"}
			break
		}
		runtime.authorizations += len(leaseRequest.Cells)
		runtime.cell.NetworkState = "normal"
		payload = map[string]any{"result": "applied", "count": len(leaseRequest.Cells)}
	case "FREEZE":
		runtime.cell.State = "frozen"
		payload = map[string]string{"result": "applied"}
	case "UNFREEZE":
		runtime.cell.State = "running"
		payload = map[string]string{"result": "applied"}
	case "REVOKE_NETWORK":
		runtime.cell.NetworkState = "revoked"
		payload = map[string]string{"result": "applied"}
	case "RESTORE_NETWORK":
		runtime.cell.NetworkState = "normal"
		payload = map[string]string{"result": "applied"}
	default:
		status = "ERR"
		payload = map[string]string{"error": "rejected"}
	}
	runtime.mu.Unlock()
	encodedJSON, _ := json.Marshal(payload)
	encoded := base64.RawURLEncoding.EncodeToString(encodedJSON)
	response := cellWireResponse{
		Version: cellProtocol, Nonce: request.Nonce,
		Status: status, Payload: encoded,
	}
	response.MAC = coreipc.CoreMAC(
		runtime.key, response.Version, response.Nonce,
		response.Status, response.Payload,
	)
	message, _ := json.Marshal(response)
	_, _ = connection.Write(append(message, '\n'))
}

func TestGaiaCellsAdapterAuthenticatedLifecycle(t *testing.T) {
	adapter, runtime, cleanup := startMockCellRuntime(t)
	defer cleanup()
	status := adapter.Status(true)
	if !status.Healthy || status.Availability != "online" || len(status.Cells) != 1 {
		t.Fatalf("unexpected adapter status: %+v", status)
	}
	runtime.mu.Lock()
	authorizations, network := runtime.authorizations, runtime.cell.NetworkState
	runtime.mu.Unlock()
	if authorizations != 1 || network != "normal" {
		t.Fatalf("per-cell network lease was not applied: authorizations=%d network=%s", authorizations, network)
	}
	cell := status.Cells[0]
	if err := adapter.Action("FREEZE", cell.UUID, cell.Generation, cell.CgroupID); err != nil {
		t.Fatal(err)
	}
	runtime.mu.Lock()
	state := runtime.cell.State
	runtime.mu.Unlock()
	if state != "frozen" {
		t.Fatalf("typed freeze did not reach runtime: %s", state)
	}
}

func TestGaiaCellTransactionIsReversibleAndIdentityBound(t *testing.T) {
	adapter, runtime, cleanup := startMockCellRuntime(t)
	defer cleanup()
	applier := NewTransactionApplier(adapter)
	engine, _, _ := newTestTransactionEngine(
		t, applier, func(evidence.Record) error { return nil },
	)
	if _, err := adapter.List(); err != nil {
		t.Fatal(err)
	}
	runtime.mu.Lock()
	cell := runtime.cell
	runtime.mu.Unlock()
	payload, err := json.Marshal(IsolationRequest{
		UUID: cell.UUID, Generation: cell.Generation,
		CgroupID: cell.CgroupID, Action: "revoke-network",
	})
	if err != nil {
		t.Fatal(err)
	}
	preview, err := engine.Preview(
		TransactionType, "Revoke Gaia Cell network",
		"contain suspicious workspace", payload,
	)
	if err != nil {
		t.Fatal(err)
	}
	applied, err := engine.Apply(preview.ID, "APPLY "+preview.ID)
	if err != nil || applied.Status != "applied" {
		t.Fatalf("cell isolation failed: applied=%+v err=%v", applied, err)
	}
	runtime.mu.Lock()
	network := runtime.cell.NetworkState
	runtime.mu.Unlock()
	if network != "revoked" {
		t.Fatalf("network isolation not applied: %s", network)
	}
	if _, err := engine.Reverse(applied.ID, "REVERSE "+applied.ID); err != nil {
		t.Fatal(err)
	}
	runtime.mu.Lock()
	network = runtime.cell.NetworkState
	runtime.mu.Unlock()
	if network != "normal" {
		t.Fatalf("network isolation not reversed: %s", network)
	}
}

func TestGaiaCellsRejectsInvalidIdentityAndUnavailableRuntime(t *testing.T) {
	if validCellUUID("../not-a-cell") {
		t.Fatal("invalid Cell UUID accepted")
	}
	cell := GaiaCell{
		Version: 1, UUID: "01234567-89ab-cdef-0123-456789abcdef",
		Profile: "default", Class: "application", CgroupPath: "/tmp/forged", CgroupID: 1,
		PolicyDigest: strings.Repeat("ab", 32), Generation: 1,
		State: "running", NetworkState: "guarded", ObservedAt: time.Now().UTC(),
	}
	if err := validateGaiaCell(cell); err == nil {
		t.Fatal("Cell outside cgroup v2 jail was accepted")
	}
	adapter := NewAdapter(config.CellsConfig{
		Enabled: false, Socket: "/run/gaia-cells/control.sock",
		AuthKeyFile: "/not/used", RequestTimeoutMillis: 1000,
	})
	status := adapter.Status(true)
	if status.Healthy || status.Availability != "disabled" {
		t.Fatalf("disabled runtime state is invalid: %+v", status)
	}
	if _, err := adapter.List(); err == nil {
		t.Fatal("disabled adapter unexpectedly listed cells")
	}
}

// TestCellGuardConfineThroughRealTransactionEngine wires the extracted guard
// to a real *policy.TransactionEngine: the preview/apply confirmation
// ("APPLY "+id), the identity-bound applier, the runtime action and the event
// bookkeeping must all work together without the root *State.
func TestCellGuardConfineThroughRealTransactionEngine(t *testing.T) {
	adapter, runtime, cleanup := startMockCellRuntime(t)
	defer cleanup()
	if status := adapter.Status(true); !status.Healthy || !status.Enabled || len(status.Cells) != 1 {
		t.Fatalf("adapter not online: %+v", status)
	}
	applier := NewTransactionApplier(adapter)
	engine, _, _ := newTestTransactionEngine(t, applier, func(evidence.Record) error { return nil })
	incidents := &fakeIncidents{incidents: []state.XDRIncident{{ID: "inc-real-1", Score: 240, CellCgroupID: 4815}}}
	events := &fakeEvents{}
	cfg := config.DefaultConfig().Cells
	cfg.AutoConfine = true
	cfg.AutoConfineCooldownSeconds = 300
	guard := NewGuard(cfg, GuardPorts{
		Cells: adapter, Incidents: incidents, Transactions: engine, Events: events,
	})
	now := time.Unix(1_800_000_000, 0).UTC()
	guard.now = func() time.Time { return now }

	result, err := guard.Confine(4815, config.CellActionRevokeNetwork, "contain suspicious workspace")
	if err != nil {
		t.Fatalf("confine through real transaction engine failed: %v", err)
	}
	if result.State != "applied" || result.Transaction == "" || result.CellUUID != runtime.cell.UUID {
		t.Fatalf("confine result = %+v", result)
	}
	runtime.mu.Lock()
	network, runtimeState := runtime.cell.NetworkState, runtime.cell.State
	runtime.mu.Unlock()
	if network != "revoked" || runtimeState != "running" {
		t.Fatalf("runtime state after revoke-network = %s / %s", runtimeState, network)
	}
	status := guard.Status()
	if status.Isolated != 1 || status.Refused != 0 || len(status.Recent) != 1 || status.Recent[0] != result {
		t.Fatalf("guard status after real confine = %+v", status)
	}
	recorded := events.snapshot()
	if len(recorded) != 1 || recorded[0].Kind != "cells.isolated" ||
		recorded[0].Severity != "high" || recorded[0].Source != "cells" ||
		!strings.Contains(recorded[0].Message, "via "+result.Transaction) {
		t.Fatalf("guard event after real confine = %+v", recorded)
	}
}
