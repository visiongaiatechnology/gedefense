// STATUS: DIAMANT VGT SUPREME
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"sync"
)

type SysctlProfile struct {
	Name   string            `json:"name"`
	Values map[string]string `json:"values"`
}

type SysctlTransactionApplier struct {
	mu                 sync.RWMutex
	core               SysctlCore
	profiles           map[string]SysctlProfile
	defaultProfile     string
	allowAdHocControls bool
	// settingsSource, when wired, resolves the administrable profile catalogue from
	// the persisted Fabric revision on every preview/reverse. The compiled-in
	// defaults are only the seed; an operator-defined profile must be usable without
	// a service restart (AP 4 persistent-profile alignment).
	settingsSource func() HardeningSysctlSettings
}

// SetSettingsSource installs the resolver of the persisted Host Security sysctl
// catalogue. A nil source restores the compiled-in default catalogue.
func (a *SysctlTransactionApplier) SetSettingsSource(source func() HardeningSysctlSettings) {
	if a == nil {
		return
	}
	a.mu.Lock()
	a.settingsSource = source
	a.mu.Unlock()
}

// refreshProfiles re-reads the persisted catalogue before a decision that depends
// on it. An invalid persisted catalogue fails closed instead of silently applying
// the wrong profile.
func (a *SysctlTransactionApplier) refreshProfiles() error {
	a.mu.RLock()
	source := a.settingsSource
	a.mu.RUnlock()
	if source == nil {
		return nil
	}
	return a.UpdateProfiles(source())
}

type sysctlControlDefinition struct {
	// Mask is the deterministic identity bit of one control inside a custom
	// profile name. It was uint16 while the catalogue had 11 entries; M5.1 grows
	// the catalogue to 21 controls, so the identity space is uint32 now.
	Mask   uint32
	Values map[string]string
}

var sysctlControlDefinitions = map[string]sysctlControlDefinition{
	"kernel.aslr": {Mask: 1 << 0, Values: map[string]string{
		"kernel.randomize_va_space": "2",
	}},
	"kernel.kptr": {Mask: 1 << 1, Values: map[string]string{
		"kernel.kptr_restrict": "2",
	}},
	"kernel.dmesg": {Mask: 1 << 2, Values: map[string]string{
		"kernel.dmesg_restrict": "1",
	}},
	"kernel.ptrace": {Mask: 1 << 3, Values: map[string]string{
		"kernel.yama.ptrace_scope": "2",
	}},
	"kernel.bpf": {Mask: 1 << 4, Values: map[string]string{
		"kernel.unprivileged_bpf_disabled": "1",
	}},
	// Closing the unprivileged user-namespace boundary is the one managed control that removes the
	// entry point of a whole class of local kernel exploits: without a namespace of their own,
	// unprivileged processes cannot hold CAP_NET_RAW and therefore cannot feed crafted packet
	// metadata into the host stack. It is a real trade (rootless containers and bubblewrap stop
	// working), which is why it is a switch the operator flips - never something the platform flips
	// by itself.
	"kernel.userns": {Mask: 1 << 10, Values: map[string]string{
		"kernel.unprivileged_userns_clone": "0",
	}},
	"filesystem.protected-links": {Mask: 1 << 5, Values: map[string]string{
		"fs.protected_fifos": "2", "fs.protected_regular": "2",
	}},
	"filesystem.suid-dumps": {Mask: 1 << 6, Values: map[string]string{
		"fs.suid_dumpable": "0",
	}},
	"network.syn-cookies": {Mask: 1 << 7, Values: map[string]string{
		"net.ipv4.tcp_syncookies": "1",
	}},
	"network.ipv4-redirects": {Mask: 1 << 8, Values: map[string]string{
		"net.ipv4.conf.all.accept_redirects":     "0",
		"net.ipv4.conf.default.accept_redirects": "0",
		"net.ipv4.conf.all.send_redirects":       "0",
		"net.ipv4.conf.default.send_redirects":   "0",
	}},
	"network.ipv6-redirects": {Mask: 1 << 9, Values: map[string]string{
		"net.ipv6.conf.all.accept_redirects":     "0",
		"net.ipv6.conf.default.accept_redirects": "0",
	}},
	// ---------------------------------------------------------------- M5.1
	// CIS/Lynis Level-1 sysctl catalogue. Every value below is a documented,
	// distribution-neutral default; nothing here is a hidden behaviour switch.
	// Controls are opt-in through a profile or an explicit ad-hoc selection, and
	// the transaction engine keeps preview/apply/verify/reverse semantics.
	"network.rp-filter": {Mask: 1 << 11, Values: map[string]string{
		"net.ipv4.conf.all.rp_filter": "1", "net.ipv4.conf.default.rp_filter": "1",
	}},
	"network.log-martians": {Mask: 1 << 12, Values: map[string]string{
		"net.ipv4.conf.all.log_martians": "1", "net.ipv4.conf.default.log_martians": "1",
	}},
	"network.icmp-hardening": {Mask: 1 << 13, Values: map[string]string{
		"net.ipv4.icmp_echo_ignore_broadcasts":       "1",
		"net.ipv4.icmp_ignore_bogus_error_responses": "1",
	}},
	"filesystem.protected-hardlinks": {Mask: 1 << 14, Values: map[string]string{
		"fs.protected_hardlinks": "1",
	}},
	"filesystem.protected-symlinks": {Mask: 1 << 15, Values: map[string]string{
		"fs.protected_symlinks": "1",
	}},
	"kernel.sysrq": {Mask: 1 << 16, Values: map[string]string{
		"kernel.sysrq": "0",
	}},
	"kernel.perf-event": {Mask: 1 << 17, Values: map[string]string{
		"kernel.perf_event_paranoid": "3",
	}},
	"kernel.tty-ldisc": {Mask: 1 << 18, Values: map[string]string{
		"dev.tty.ldisc_autoload": "0",
	}},
	"memory.swappiness": {Mask: 1 << 19, Values: map[string]string{
		"vm.swappiness": "10",
	}},
	// Context-dependent and deliberately NOT part of any shipped default profile:
	// disabling IPv6 breaks hosts that actually use it. An operator may select it
	// explicitly (ad-hoc control selection or a custom profile) after checking the
	// host's networking; the posture check below states the result either way.
	"network.ipv6-disable": {Mask: 1 << 20, Values: map[string]string{
		"net.ipv6.conf.all.disable_ipv6": "1", "net.ipv6.conf.default.disable_ipv6": "1",
	}},
	// ---------------------------------------------------------------- AP-4
	// V6.3.0 AP-4: io_uring syscall-bypass closure and memfd exec hardening. Both
	// controls are strictly opt-in: no shipped profile references them, because
	// both are context-dependent kernel behaviour changes.
	//
	// kernel.io_uring_disabled=1 restricts ring creation to CAP_SYS_ADMIN / the
	// io_uring_group. That is the only recommended hardening target. The value 2
	// disables io_uring entirely and breaks databases, storage stacks and
	// uring-based runtimes, so 2 is NEVER a default and never the recommendation;
	// the value domain stays selectable only by an explicit operator decision.
	"kernel.io-uring": {Mask: 1 << 22, Values: map[string]string{
		"kernel.io_uring_disabled": "1",
	}},
	// vm.memfd_noexec=2 denies executing code from executable memfds (the
	// hardened opt-in against fileless/memfd loaders). Some JIT/launcher
	// workflows that rely on memfd execution stop working, so it is opt-in.
	"vm.memfd-noexec": {Mask: 1 << 23, Values: map[string]string{
		"vm.memfd_noexec": "2",
	}},
}

// sysctlControlReservedMaskBits is the catalogue identity bit that stays
// deliberately unassigned. The AP-4 control allocation skips it: the M5.1
// regression test pins `astraeaos-custom-200000` as an invalid persistent state,
// so the audit trail of custom profile names must not silently become valid. The
// mask ceiling is therefore 0x00df_ffff (bits 0..20 + 22 + 23), not contiguous.
const sysctlControlReservedMaskBits uint32 = 1 << 21

// sysctlControlMaskCeiling is the OR of every control identity bit. The
// persistent hardening state may only carry a custom mask built from this
// closed catalogue, so the validator follows the catalogue automatically.
func sysctlControlMaskCeiling() uint32 {
	var ceiling uint32
	for _, definition := range sysctlControlDefinitions {
		ceiling |= definition.Mask
	}
	return ceiling
}

// ------------------------------------------------------------ recommendations

// Hardening recommendation schedules.
const (
	// sysctlAppliesLive is a runtime sysctl the typed transaction engine can
	// preview/apply/verify/reverse.
	sysctlAppliesLive = "live"
	// sysctlAppliesReboot is a kernel boot parameter (or otherwise immutable at
	// runtime): documented, never written by the transaction engine.
	sysctlAppliesReboot = "reboot"
	// sysctlAppliesLockdown is owned by the existing lockdown subsystem: the
	// recommendation is informational so a second live apply path is not created.
	sysctlAppliesLockdown = "lockdown"
)

// SysctlHardeningRecommendation is one documented hardening recommendation. A
// managed recommendation is additionally reachable through the typed sysctl
// transaction engine (managed==true and the key/value appears in
// sysctlControlDefinitions); an unmanaged recommendation is informational only
// and must never be written by the transaction engine.
type SysctlHardeningRecommendation struct {
	Key           string   `json:"key"`
	Recommended   string   `json:"recommended"`
	AllowedValues []string `json:"allowed_values"`
	Applies       string   `json:"applies"`
	Managed       bool     `json:"managed"`
	OptIn         bool     `json:"opt_in"`
	Rationale     string   `json:"rationale"`
}

// sysctlHardeningRecommendations is the V6.3.0 AP-4 hardening schedule. It
// deliberately does not duplicate the catalogue: the two io_uring/memfd entries
// point at the managed controls above, the two informational entries document
// controls the platform must NOT apply live (boot parameter / existing lockdown
// path).
var sysctlHardeningRecommendations = []SysctlHardeningRecommendation{
	{
		Key:           "kernel.io_uring_disabled",
		Recommended:   "1",
		AllowedValues: []string{"0", "1", "2"},
		Applies:       sysctlAppliesLive,
		Managed:       true,
		OptIn:         true,
		Rationale: "1 restricts io_uring ring creation to CAP_SYS_ADMIN and the io_uring_group; " +
			"the hardened default is opt-in because io_uring is a legitimate performance interface. " +
			"2 disables io_uring entirely and breaks databases, storage stacks and uring-based " +
			"runtimes, so 2 is never the default and never the recommendation.",
	},
	{
		Key:           "vm.memfd_noexec",
		Recommended:   "2",
		AllowedValues: []string{"0", "1", "2"},
		Applies:       sysctlAppliesLive,
		Managed:       true,
		OptIn:         true,
		Rationale: "2 denies executing code from executable memfds (fileless/memfd loader hardening); " +
			"opt-in because JIT and launcher workflows that rely on memfd execution stop working.",
	},
	{
		Key:           "module.sig_enforce",
		Recommended:   "1",
		AllowedValues: []string{"0", "1"},
		Applies:       sysctlAppliesReboot,
		Managed:       false,
		OptIn:         true,
		Rationale: "enforce signed kernel modules. This is a kernel boot parameter " +
			"(module.sig_enforce=1) and cannot be changed at runtime; it is documented here as an " +
			"informational recommendation only and is never written by the transaction engine.",
	},
	{
		Key:           "kernel.kexec_load_disabled",
		Recommended:   "1",
		AllowedValues: []string{"0", "1"},
		Applies:       sysctlAppliesLockdown,
		Managed:       false,
		OptIn:         false,
		Rationale: "disable kexec loading (kexec-based bootkit prevention). The existing lockdown " +
			"path owns this control; it is documented here for operator guidance only and no second " +
			"live apply path is created.",
	},
	{
		Key:           "kernel.unprivileged_bpf_disabled",
		Recommended:   "1",
		AllowedValues: []string{"0", "1", "2"},
		Applies:       sysctlAppliesLive,
		Managed:       true,
		OptIn:         false,
		Rationale: "EDR/Hardened Max: block unprivileged BPF loading so only the trusted loader set " +
			"can create programs; the managed kernel.bpf control applies it through the typed " +
			"compare-and-set transaction. It is not part of the linux-server-balanced default because " +
			"older tooling may rely on unprivileged BPF, so enabling it stays an explicit posture choice.",
	},
}

// sysctlHardeningRecommendationCatalogue returns a defensive copy of the
// recommendation schedule for the API projection.
func sysctlHardeningRecommendationCatalogue() []SysctlHardeningRecommendation {
	out := make([]SysctlHardeningRecommendation, 0, len(sysctlHardeningRecommendations))
	for _, recommendation := range sysctlHardeningRecommendations {
		copied := recommendation
		copied.AllowedValues = append([]string(nil), recommendation.AllowedValues...)
		out = append(out, copied)
	}
	return out
}

// sysctlHardeningRecommendationFor returns one recommendation by sysctl key.
func sysctlHardeningRecommendationFor(key string) (SysctlHardeningRecommendation, bool) {
	for _, recommendation := range sysctlHardeningRecommendations {
		if recommendation.Key != key {
			continue
		}
		copied := recommendation
		copied.AllowedValues = append([]string(nil), recommendation.AllowedValues...)
		return copied, true
	}
	return SysctlHardeningRecommendation{}, false
}

// sysctlHardeningValueAllowed reports whether one value is inside the documented
// value domain of a recommended key. Unknown keys and empty values are invalid.
func sysctlHardeningValueAllowed(key, value string) bool {
	recommendation, ok := sysctlHardeningRecommendationFor(key)
	if !ok {
		return false
	}
	for _, allowed := range recommendation.AllowedValues {
		if allowed == value {
			return true
		}
	}
	return false
}

type SysctlCore interface {
	SysctlGet(key string) (string, error)
	SysctlCompareSet(key, expected, desired string) error
	HardeningProfileState() (string, error)
	HardeningProfileCompareSet(expected, desired string) error
}

func NewSysctlTransactionApplier(core SysctlCore) *SysctlTransactionApplier {
	defaults := defaultHardeningFabricSettings(Config{}, "").Sysctl
	profiles, err := buildSysctlProfiles(defaults.Profiles)
	if err != nil {
		// The compiled-in defaults are validated at build time by the settings
		// schema test; an error here would be a programming fault, not an
		// operator error.
		panic(fmt.Sprintf("built-in sysctl profiles are invalid: %v", err))
	}
	return &SysctlTransactionApplier{
		core:               core,
		profiles:           profiles,
		defaultProfile:     defaults.DefaultProfile,
		allowAdHocControls: defaults.AllowAdHocControls,
	}
}

// profileSet returns the active profile map and the administrable selection
// policy under one read lock, so a preview or apply never mixes two revisions.
func (a *SysctlTransactionApplier) profileSet() (map[string]SysctlProfile, string, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.profiles, a.defaultProfile, a.allowAdHocControls
}
func (a *SysctlTransactionApplier) Type() string {
	return "hardening.sysctl-profile"
}

func (a *SysctlTransactionApplier) Preview(
	payload json.RawMessage,
) (json.RawMessage, json.RawMessage, error) {
	if a.core == nil {
		return nil, nil, errors.New("privileged core is unavailable")
	}
	if err := a.refreshProfiles(); err != nil {
		return nil, nil, fmt.Errorf("hardening profile catalogue is invalid: %w", err)
	}
	profiles, defaultProfile, allowAdHoc := a.profileSet()
	profile, err := decodeSysctlProfileRequest(payload, profiles, defaultProfile, allowAdHoc)
	if err != nil {
		return nil, nil, err
	}
	before := make(map[string]string, len(profile.Values))
	for _, key := range sortedJSONMapKeys(profile.Values) {
		value, err := a.core.SysctlGet(key)
		if err != nil {
			return nil, nil, fmt.Errorf("hardening pre-state unavailable for %s: %w", key, err)
		}
		before[key] = value
	}
	persistent, err := a.core.HardeningProfileState()
	if err != nil {
		return nil, nil, fmt.Errorf("persistent hardening pre-state unavailable: %w", err)
	}
	plan, err := json.Marshal(profile)
	if err != nil {
		return nil, nil, err
	}
	captured, err := json.Marshal(map[string]any{
		"profile":    profile.Name,
		"values":     before,
		"persistent": persistent,
	})
	return plan, captured, err
}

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
	if len(request.Controls) > len(sysctlControlDefinitions) {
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
		definition, exists := sysctlControlDefinitions[controlID]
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
		if !validSysctlKey(key) || !validSysctlToken(value) {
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
		if !validSysctlKey(key) || !validSysctlToken(value) {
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
					return nil, &RecoveryRequiredError{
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
			return nil, &RecoveryRequiredError{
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
		return &RecoveryRequiredError{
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
	for _, def := range sysctlControlDefinitions {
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
