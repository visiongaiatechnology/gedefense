// STATUS: DIAMANT VGT SUPREME
package integrity

// Welle 4 / W4-I3a: sysctl transaction decode / apply / verify / reverse /
// recovery path, split 1:1 from control/hardening_sysctl.go. Transaction key
// order, compare-set preconditions, inverse rollback and the
// policy.RecoveryRequiredError stages are unchanged.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"

	"github.com/visiongaiatechnology/gedefense/control/internal/coreipc"
	"github.com/visiongaiatechnology/gedefense/control/internal/policy"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

func decodeSysctlProfileRequest(payload json.RawMessage, profiles map[string]SysctlProfile, defaultProfile string, allowAdHoc bool) (SysctlProfile, error) {
	var request struct {
		Profile  string   `json:"profile"`
		Controls []string `json:"controls"`
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		return SysctlProfile{}, errors.New("invalid hardening profile request")
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return SysctlProfile{}, errors.New("hardening profile request contains trailing data")
	}
	if request.Controls != nil && len(request.Controls) == 0 {
		return SysctlProfile{}, errors.New("control selection must not be empty")
	}
	if request.Profile == "" && len(request.Controls) == 0 && defaultProfile != "" {
		request.Profile = defaultProfile
	}
	if (request.Profile == "") == (len(request.Controls) == 0) {
		return SysctlProfile{}, errors.New("exactly one hardening profile or control selection is required")
	}
	if request.Profile == "" && !allowAdHoc {
		return SysctlProfile{}, errors.New("ad-hoc hardening control selections are disabled by policy")
	}
	if request.Profile != "" {
		if len(request.Profile) > 64 {
			return SysctlProfile{}, errors.New("hardening profile is outside bounds")
		}
		profile, exists := profiles[request.Profile]
		if !exists {
			return SysctlProfile{}, errors.New("hardening profile is not supported")
		}
		return profile, nil
	}
	if len(request.Controls) > len(settings.SysctlControlDefinitions) {
		return SysctlProfile{}, errors.New("hardening control selection is outside bounds")
	}
	controls := append([]string(nil), request.Controls...)
	sort.Strings(controls)
	values := make(map[string]string)
	var mask uint32
	for index, controlID := range controls {
		if index > 0 && controls[index-1] == controlID {
			return SysctlProfile{}, errors.New("hardening control selection contains duplicates")
		}
		definition, exists := settings.SysctlControlDefinitions[controlID]
		if !exists {
			return SysctlProfile{}, errors.New("hardening control is not supported")
		}
		mask |= definition.Mask
		for key, value := range definition.Values {
			values[key] = value
		}
	}
	if mask == 0 || len(values) == 0 {
		return SysctlProfile{}, errors.New("hardening control selection is empty")
	}
	return SysctlProfile{
		Name: fmt.Sprintf("astraeaos-custom-%04x", mask), Values: values,
	}, nil
}

func decodeSysctlState(raw json.RawMessage) (string, map[string]string, string, error) {
	var state struct {
		Profile    string            `json:"profile"`
		Values     map[string]string `json:"values"`
		Persistent string            `json:"persistent"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&state); err != nil || state.Profile == "" || len(state.Values) == 0 {
		return "", nil, "", errors.New("hardening transaction state is malformed")
	}
	for key, value := range state.Values {
		if !coreipc.ValidSysctlKey(key) || !coreipc.ValidSysctlToken(value) {
			return "", nil, "", errors.New("hardening transaction state contains an invalid value")
		}
	}
	if !validHardeningState(state.Persistent) {
		return "", nil, "", errors.New("hardening transaction persistence state is invalid")
	}
	return state.Profile, state.Values, state.Persistent, nil
}

func decodeSysctlPlan(raw json.RawMessage) (SysctlProfile, error) {
	var profile SysctlProfile
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&profile); err != nil || profile.Name == "" || len(profile.Values) == 0 {
		return SysctlProfile{}, errors.New("hardening transaction plan is malformed")
	}
	for key, value := range profile.Values {
		if !coreipc.ValidSysctlKey(key) || !coreipc.ValidSysctlToken(value) {
			return SysctlProfile{}, errors.New("hardening transaction plan contains an invalid value")
		}
	}
	return profile, nil
}

func (a *SysctlTransactionApplier) Apply(
	planRaw json.RawMessage,
	beforeRaw json.RawMessage,
) (json.RawMessage, error) {
	profile, err := decodeSysctlPlan(planRaw)
	if err != nil {
		return nil, err
	}
	beforeProfile, before, beforePersistent, err := decodeSysctlState(beforeRaw)
	if err != nil || beforeProfile != profile.Name {
		return nil, errors.New("hardening pre-state does not match the plan")
	}
	applied := make(map[string]string, len(profile.Values))
	keys := sortedJSONMapKeys(profile.Values)
	for _, key := range keys {
		expected, exists := before[key]
		if !exists {
			return nil, errors.New("hardening pre-state is incomplete")
		}
		desired := profile.Values[key]
		current, err := a.core.SysctlGet(key)
		if err != nil {
			rollbackErr := a.restore(applied, before)
			return nil, errors.Join(err, rollbackErr)
		}
		if current != expected && current != desired {
			rollbackErr := a.restore(applied, before)
			return nil, errors.Join(
				fmt.Errorf("hardening precondition failed for %s", key),
				rollbackErr,
			)
		}
		if current != desired {
			if err := a.core.SysctlCompareSet(key, expected, desired); err != nil {
				rollbackErr := a.restore(applied, before)
				if rollbackErr != nil {
					return nil, &policy.RecoveryRequiredError{
						Stage: "apply_rollback", Err: errors.Join(err, rollbackErr),
					}
				}
				return nil, err
			}
		}
		applied[key] = desired
	}
	if err := a.core.HardeningProfileCompareSet(beforePersistent, profile.Name); err != nil {
		rollbackErr := a.restore(applied, before)
		if rollbackErr != nil {
			return nil, &policy.RecoveryRequiredError{
				Stage: "persistence_apply_rollback", Err: errors.Join(err, rollbackErr),
			}
		}
		return nil, err
	}
	return json.Marshal(map[string]any{
		"profile":    profile.Name,
		"values":     applied,
		"persistent": profile.Name,
	})
}

func (a *SysctlTransactionApplier) Verify(
	planRaw json.RawMessage,
	afterRaw json.RawMessage,
) error {
	profile, err := decodeSysctlPlan(planRaw)
	if err != nil {
		return err
	}
	afterProfile, after, afterPersistent, err := decodeSysctlState(afterRaw)
	if err != nil || afterProfile != profile.Name || afterPersistent != profile.Name {
		return errors.New("hardening post-state does not match the plan")
	}
	for _, key := range sortedJSONMapKeys(profile.Values) {
		current, err := a.core.SysctlGet(key)
		if err != nil || current != profile.Values[key] || after[key] != current {
			return fmt.Errorf("hardening post-state verification failed for %s", key)
		}
	}
	persistent, err := a.core.HardeningProfileState()
	if err != nil || persistent != profile.Name {
		return errors.New("persistent hardening post-state verification failed")
	}
	return nil
}

func (a *SysctlTransactionApplier) Reverse(
	beforeRaw json.RawMessage,
	afterRaw json.RawMessage,
) error {
	if err := a.refreshProfiles(); err != nil {
		return fmt.Errorf("hardening profile catalogue is invalid: %w", err)
	}
	beforeProfile, before, beforePersistent, err := decodeSysctlState(beforeRaw)
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(afterRaw)) == 0 {
		profiles, _, _ := a.profileSet()
		var expectedValues map[string]string
		if profile, exists := profiles[beforeProfile]; exists {
			expectedValues = profile.Values
		} else {
			expectedValues = recoveryExpectedValuesFromCatalogue(before)
		}
		if len(expectedValues) == 0 {
			return errors.New("hardening recovery profile is unavailable")
		}
		currentPersistent, persistentErr := a.core.HardeningProfileState()
		if persistentErr != nil {
			return persistentErr
		}
		if currentPersistent != beforePersistent {
			if err := a.core.HardeningProfileCompareSet(currentPersistent, beforePersistent); err != nil {
				return err
			}
		}
		return a.restore(expectedValues, before)
	}
	afterProfile, after, afterPersistent, err := decodeSysctlState(afterRaw)
	if err != nil || afterProfile != beforeProfile {
		return errors.New("hardening reverse-state does not match")
	}
	if err := a.core.HardeningProfileCompareSet(afterPersistent, beforePersistent); err != nil {
		return err
	}
	if err := a.restore(after, before); err != nil {
		persistenceRollbackErr := a.core.HardeningProfileCompareSet(beforePersistent, afterPersistent)
		return &policy.RecoveryRequiredError{
			Stage: "reverse_runtime",
			Err:   errors.Join(err, persistenceRollbackErr),
		}
	}
	return nil
}

func (a *SysctlTransactionApplier) restore(
	current map[string]string,
	before map[string]string,
) error {
	keys := sortedJSONMapKeys(current)
	var result error
	for index := len(keys) - 1; index >= 0; index-- {
		key := keys[index]
		expected := current[key]
		desired, exists := before[key]
		if !exists {
			result = errors.Join(result, fmt.Errorf("missing reverse value for %s", key))
			continue
		}
		actual, readErr := a.core.SysctlGet(key)
		if readErr != nil {
			result = errors.Join(result, fmt.Errorf("read reverse state %s: %w", key, readErr))
			continue
		}
		if actual == desired {
			continue
		}
		if actual != expected {
			result = errors.Join(result, fmt.Errorf("reverse precondition failed for %s", key))
			continue
		}
		if err := a.core.SysctlCompareSet(key, expected, desired); err != nil {
			result = errors.Join(result, fmt.Errorf("reverse %s: %w", key, err))
		}
	}
	return result
}

func recoveryExpectedValuesFromCatalogue(before map[string]string) map[string]string {
	if len(before) == 0 {
		return nil
	}
	out := make(map[string]string, len(before))
	for _, def := range settings.SysctlControlDefinitions {
		for key, value := range def.Values {
			if _, present := before[key]; present {
				out[key] = value
			}
		}
	}
	if len(out) != len(before) {
		return nil
	}
	return out
}

// sortedJSONMapKeys is the deterministic key ordering helper used by the sysctl
// hardening applier. It is a 1:1 local copy of the root helper in
// control/transactions.go; Layer 3 cannot import the root package.
func sortedJSONMapKeys(values map[string]string) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
