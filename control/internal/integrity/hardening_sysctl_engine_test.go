// STATUS: DIAMANT VGT SUPREME
package integrity

// Welle 4 / W4-I3a: sysctl-profile apply/verify/reverse/rollback tests (3) and
// the memorySysctlCore fake moved 1:1 from control/transactions_test.go; the
// three lifecycle tests stay root.

import (
	"encoding/json"
	"errors"
	"testing"
)

type memorySysctlCore struct {
	values          map[string]string
	failKey         string
	persistent      string
	failPersistence bool
}

func (c *memorySysctlCore) SysctlGet(key string) (string, error) {
	value, exists := c.values[key]
	if !exists {
		return "", errors.New("missing sysctl")
	}
	return value, nil
}

func (c *memorySysctlCore) SysctlCompareSet(key, expected, desired string) error {
	if key == c.failKey {
		return errors.New("injected sysctl failure")
	}
	if c.values[key] != expected {
		return errors.New("compare-set mismatch")
	}
	c.values[key] = desired
	return nil
}

func (c *memorySysctlCore) HardeningProfileState() (string, error) {
	if !validHardeningState(c.persistent) {
		return "", errors.New("invalid persistent test state")
	}
	return c.persistent, nil
}

func (c *memorySysctlCore) HardeningProfileCompareSet(expected, desired string) error {
	if c.failPersistence {
		return errors.New("injected persistent hardening failure")
	}
	if c.persistent != expected {
		return errors.New("persistent compare-set mismatch")
	}
	c.persistent = desired
	return nil
}

func TestSysctlProfileApplierAppliesVerifiesAndReverses(t *testing.T) {
	t.Parallel()
	core := &memorySysctlCore{values: make(map[string]string), persistent: "absent"}
	applier := NewSysctlTransactionApplier(core)
	profile := applier.profiles["linux-server-balanced"]
	for key := range profile.Values {
		core.values[key] = "0"
	}
	plan, before, err := applier.Preview(json.RawMessage(`{"profile":"linux-server-balanced"}`))
	if err != nil {
		t.Fatal(err)
	}
	after, err := applier.Apply(plan, before)
	if err != nil {
		t.Fatal(err)
	}
	if err := applier.Verify(plan, after); err != nil {
		t.Fatal(err)
	}
	if core.persistent != "linux-server-balanced" {
		t.Fatalf("persistent profile not applied: %s", core.persistent)
	}
	if err := applier.Reverse(before, after); err != nil {
		t.Fatal(err)
	}
	for key, value := range core.values {
		if value != "0" {
			t.Fatalf("sysctl %s was not reversed: %s", key, value)
		}
	}
	if core.persistent != "absent" {
		t.Fatalf("persistent profile not reversed: %s", core.persistent)
	}
}

func TestSysctlProfileRollsBackPartialFailure(t *testing.T) {
	t.Parallel()
	core := &memorySysctlCore{values: make(map[string]string), persistent: "absent"}
	applier := NewSysctlTransactionApplier(core)
	profile := applier.profiles["linux-server-balanced"]
	keys := sortedJSONMapKeys(profile.Values)
	for _, key := range keys {
		core.values[key] = "0"
	}
	nonZero := 0
	for _, key := range keys {
		if profile.Values[key] != "0" {
			nonZero++
			if nonZero == 2 {
				core.failKey = key
				break
			}
		}
	}
	plan, before, err := applier.Preview(json.RawMessage(`{"profile":"linux-server-balanced"}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := applier.Apply(plan, before); err == nil {
		t.Fatal("injected sysctl failure unexpectedly succeeded")
	}
	for key, value := range core.values {
		if value != "0" {
			t.Fatalf("partial sysctl mutation remained at %s=%s", key, value)
		}
	}
}

func TestSysctlProfileRollsBackRuntimeWhenPersistenceFails(t *testing.T) {
	t.Parallel()
	core := &memorySysctlCore{
		values:          make(map[string]string),
		persistent:      "absent",
		failPersistence: true,
	}
	applier := NewSysctlTransactionApplier(core)
	profile := applier.profiles["linux-server-balanced"]
	for key := range profile.Values {
		core.values[key] = "0"
	}
	plan, before, err := applier.Preview(json.RawMessage(`{"profile":"linux-server-balanced"}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := applier.Apply(plan, before); err == nil {
		t.Fatal("persistent failure unexpectedly succeeded")
	}
	for key, value := range core.values {
		if value != "0" {
			t.Fatalf("runtime mutation remained after persistence failure at %s=%s", key, value)
		}
	}
	if core.persistent != "absent" {
		t.Fatalf("persistent state changed after injected failure: %s", core.persistent)
	}
}
