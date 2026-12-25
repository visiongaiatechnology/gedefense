// STATUS: DIAMANT VGT SUPREME
package coreipc

import (
	"errors"
	"fmt"
	"strings"
)

func validSysctlToken(value string) bool {
	if value == "" || len(value) > 32 {
		return false
	}
	for _, character := range value {
		if (character < '0' || character > '9') && character != '-' {
			return false
		}
	}
	return true
}

func (c *Client) SysctlGet(key string) (string, error) {
	if !validSysctlKey(key) {
		return "", errors.New("invalid sysctl key")
	}
	value, err := c.command("SYSCTL_GET", key)
	if err != nil {
		return "", err
	}
	if !validSysctlToken(value) {
		return "", errors.New("core returned an invalid sysctl value")
	}
	return value, nil
}

func (c *Client) SysctlCompareSet(key, expected, desired string) error {
	if !validSysctlKey(key) || !validSysctlToken(expected) || !validSysctlToken(desired) {
		return errors.New("invalid sysctl compare-set request")
	}
	state, err := c.command("SYSCTL_SET", key, expected, desired)
	if err != nil {
		return err
	}
	if state != desired {
		return fmt.Errorf("core returned unexpected sysctl state %q", state)
	}
	return nil
}

// validHardeningState applies the root-owned persistent hardening profile
// validator (bound to the shipped sysctl catalogue). A missing validator fails
// closed: every value is reported as invalid.
func (c *Client) validHardeningState(value string) bool {
	return c != nil && c.hardeningStateValidator != nil && c.hardeningStateValidator(value)
}

// HardeningProfileState reads the persistent hardening profile state.
func (c *Client) HardeningProfileState() (string, error) {
	state, err := c.command("HARDENING_GET")
	if err != nil {
		return "", err
	}
	if !c.validHardeningState(state) {
		return "", errors.New("core returned an invalid persistent hardening state")
	}
	return state, nil
}

// HardeningProfileCompareSet applies the compare-and-set state transition.
func (c *Client) HardeningProfileCompareSet(expected, desired string) error {
	if !c.validHardeningState(expected) || !c.validHardeningState(desired) {
		return errors.New("invalid persistent hardening compare-set request")
	}
	state, err := c.command("HARDENING_SET", expected, desired)
	if err != nil {
		return err
	}
	if state != desired {
		return fmt.Errorf("core returned unexpected persistent hardening state %q", state)
	}
	return nil
}

func validSysctlKey(key string) bool {
	if key == "" || len(key) > 96 || strings.HasPrefix(key, ".") || strings.HasSuffix(key, ".") {
		return false
	}
	for _, character := range key {
		if (character < 'a' || character > 'z') &&
			(character < '0' || character > '9') &&
			character != '_' && character != '.' {
			return false
		}
	}
	return true
}
