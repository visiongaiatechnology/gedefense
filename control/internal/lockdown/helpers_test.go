// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package lockdown

// Shared fixtures for the nine moved engine tests: authenticated fake core,
// engine-local StatePort fake and the settings/cipher bootstrap. The root
// integration tests keep their real *State and *EvidenceLedger fixtures.

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	"github.com/visiongaiatechnology/gedefense/control/internal/coreipc"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

// ------------------------------------------------------------- fake core IPC

// lockdownFakeCore answers authenticated VGT4 requests from the engine. Its
// handler receives the full field slice (protocol, stamp, nonce, command...).
type lockdownFakeCore struct {
	t        *testing.T
	client   *CoreClient
	listener net.Listener
	mu       sync.Mutex
	requests []string
	args     map[string][]string
	handler  func(fields []string) (string, string)
}

func newLockdownFakeCore(t *testing.T) *lockdownFakeCore {
	t.Helper()
	dir := t.TempDir()
	socket := filepath.Join(dir, "core.sock")
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatalf("fake core key: %v", err)
	}
	client := coreipc.NewClient(socket, key, 2*time.Second)
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatalf("fake core listener: %v", err)
	}
	fake := &lockdownFakeCore{t: t, client: client, listener: listener, args: make(map[string][]string)}
	fake.handler = lockdownDefaultCoreHandler("0badc0de")
	go fake.acceptLoop()
	t.Cleanup(func() { _ = listener.Close() })
	return fake
}

func (f *lockdownFakeCore) acceptLoop() {
	for {
		connection, err := f.listener.Accept()
		if err != nil {
			return
		}
		go f.serve(connection)
	}
}

func (f *lockdownFakeCore) serve(connection net.Conn) {
	defer connection.Close()
	line, err := bufio.NewReader(connection).ReadString('\n')
	if err != nil {
		return
	}
	fields := strings.Fields(strings.TrimSpace(line))
	if len(fields) < 5 || fields[0] != coreipc.CoreProtocol {
		return
	}
	if fields[len(fields)-1] != coreipc.CoreIPCMAC(f.client.Key(), fields[:len(fields)-1]...) {
		return
	}
	command := fields[3]
	f.mu.Lock()
	f.requests = append(f.requests, command)
	f.args[command] = append([]string(nil), fields...)
	handler := f.handler
	f.mu.Unlock()
	status, payload := handler(fields)
	tag := coreipc.CoreProtocol + "R"
	encoded := base64.RawURLEncoding.EncodeToString([]byte(payload))
	mac := coreipc.CoreIPCMAC(f.client.Key(), tag, fields[2], status, encoded)
	_, _ = connection.Write([]byte(strings.Join([]string{tag, fields[2], status, encoded, mac}, " ") + "\n"))
}

func (f *lockdownFakeCore) count(command string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	count := 0
	for _, request := range f.requests {
		if request == command {
			count++
		}
	}
	return count
}

func (f *lockdownFakeCore) total() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.requests)
}

func (f *lockdownFakeCore) setHandler(handler func(fields []string) (string, string)) {
	f.mu.Lock()
	f.handler = handler
	f.mu.Unlock()
}

// lockdownDefaultCoreHandler implements the §5 answers of a capability-complete
// core. The epoch is fixed so tests can compare it.
func lockdownDefaultCoreHandler(epoch string) func(fields []string) (string, string) {
	return func(fields []string) (string, string) {
		switch fields[3] {
		case "LOCKDOWN_STATUS":
			return "OK", "state=active;epoch=" + epoch + ";mode=locked;flags=1;phases=net,usb,cells=delegated;unsupported=sessions,dm"
		case "LOCKDOWN_ARM":
			return "OK", "armed:" + epoch
		case "LOCKDOWN_TRIGGER":
			return "OK", "triggered:" + epoch + ";phases=net,usb,tb,brokers;unsupported=hardening"
		case "LOCKDOWN_CLEAR":
			if len(fields) > 4 && fields[4] == epoch {
				return "OK", "cleared"
			}
			return "ERR", "lockdown epoch mismatch"
		case "LOCKDOWN_HEALTH":
			return "OK", "1:2:3:4:5:6"
		case "LOCKDOWN_EVENTS":
			return "OK", "empty"
		case "LOCKDOWN_VERSION":
			return "OK", coreipc.LockdownCoreVersion
		case "LOCKDOWN_EPOCH":
			return "OK", epoch
		case "XDR_STOP":
			return "OK", "stopped"
		case "XDR_CONT":
			return "OK", "resumed"
		}
		return "ERR", "unknown command"
	}
}

// fakeStatePort is the engine-local StatePort fake. Presence is dynamic and
// checked separately from RecordEvidence, exactly like the root *State.
type fakeStatePort struct {
	mu            sync.Mutex
	events        []Event
	evidence      []EvidenceRecord
	ledgerPresent bool
}

func (s *fakeStatePort) AddEvent(event Event) {
	s.mu.Lock()
	s.events = append(s.events, event)
	s.mu.Unlock()
}

func (s *fakeStatePort) RecordEvidence(record EvidenceRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.ledgerPresent {
		return nil
	}
	s.evidence = append(s.evidence, record)
	return nil
}

func (s *fakeStatePort) EvidenceLedgerPresent() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ledgerPresent
}

// ---------------------------------------------------------------- fixtures

type lockdownFixture struct {
	dir    string
	store  *SettingsStore
	state  *fakeStatePort
	core   *lockdownFakeCore
	engine *LockdownEngine
	path   string
}

// newLockdownFixture builds an enabled or inert engine. The StatePort fake has
// a present ledger by default so the evidence-first contract is exercised.
func newLockdownFixture(t *testing.T, enabled bool, mutate func(*LockdownFabricSettings)) *lockdownFixture {
	t.Helper()
	dir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Runtime.StorageKeyFile = ""
	keyPath := filepath.Join(dir, "runtime.key")
	if err := os.WriteFile(keyPath, make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := settings.NewSettingsStore(filepath.Join(dir, "runtime.json"), keyPath, cfg)
	if err != nil {
		t.Fatal(err)
	}
	state := &fakeStatePort{ledgerPresent: true}
	fixture := &lockdownFixture{dir: dir, store: store, state: state, path: filepath.Join(dir, "lockdown-engine.state")}
	if enabled {
		next := store.Get()
		settings := effectiveLockdownSettings(next)
		settings.Enabled = true
		if mutate != nil {
			mutate(&settings)
		}
		next.Lockdown = &settings
		if _, err := store.Update(next); err != nil {
			t.Fatal(err)
		}
	}
	// The fake core is always constructed so a test can prove "no request" by
	// counting, and a disabled engine must never dial it.
	fixture.core = newLockdownFakeCore(t)
	engine, err := NewLockdownEngine(LockdownEngineConfig{
		Path: fixture.path, Settings: store, Core: fixture.core.client,
		Ports: Ports{State: state},
	})
	if err != nil {
		t.Fatal(err)
	}
	fixture.engine = engine
	return fixture
}

func (f *lockdownFixture) trigger(candidate lockdownTriggerCandidate) (LockdownStatusView, error) {
	return f.engine.Trigger(candidate)
}

func lockdownPhaseStatus(phases []LockdownPhaseView, name string) string {
	for _, phase := range phases {
		if phase.Phase == name {
			return phase.Status
		}
	}
	return ""
}

func lockdownMustJSON(t *testing.T, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}
