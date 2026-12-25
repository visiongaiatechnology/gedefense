// STATUS: DIAMANT VGT SUPREME
package integrity

// Welle 4 / W4-I3a: Hardening sysctl profile catalogue, recommendation schedule
// and transaction applier state, moved 1:1 from control/hardening_sysctl.go
// (controlled split with hardening_sysctl_apply.go). The recommendation
// catalogue and its io_uring / memfd anchors are kept verbatim for audit 08;
// settings come from internal/settings directly.

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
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
	settingsSource func() settings.HardeningSysctlSettings
}

// SetSettingsSource installs the resolver of the persisted Host Security sysctl
// catalogue. A nil source restores the compiled-in default catalogue.
func (a *SysctlTransactionApplier) SetSettingsSource(source func() settings.HardeningSysctlSettings) {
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

// sysctlControlMaskCeiling is the OR of every control identity bit. The
// persistent hardening state may only carry a custom mask built from this
// closed catalogue, so the validator follows the catalogue automatically.
func sysctlControlMaskCeiling() uint32 {
	var ceiling uint32
	for _, definition := range settings.SysctlControlDefinitions {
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

// SysctlAppliesLive exports the "live" apply schedule for the root facade and
// the root XDR test; the package-internal name stays sysctlAppliesLive.
const SysctlAppliesLive = sysctlAppliesLive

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
// SysctlHardeningRecommendationFor is the W4-I3a export shim for the root
// facade; package-internal callers use sysctlHardeningRecommendationFor.
func SysctlHardeningRecommendationFor(key string) (SysctlHardeningRecommendation, bool) {
	return sysctlHardeningRecommendationFor(key)
}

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

// ValidHardeningState validates one persistent hardening profile state against
// the shipped sysctl control catalogue. It is the single source of truth behind
// the root validHardeningState wrapper injected into the IPC client.
func ValidHardeningState(value string) bool { return validHardeningState(value) }

func validHardeningState(value string) bool {
	switch value {
	case "absent", "linux-server-balanced", "astraeaos-workstation-strict", "astraeaos-cis-l1":
		return true
	}
	const prefix = "astraeaos-custom-"
	if !strings.HasPrefix(value, prefix) {
		return false
	}
	suffix := strings.TrimPrefix(value, prefix)
	// M5.1 grew the closed control catalogue from 10 to 21 bits, so a custom mask
	// needs up to 6 hex characters now. The value still has to be a non-zero subset
	// of the shipped catalogue ceiling.
	if len(suffix) < 4 || len(suffix) > 8 {
		return false
	}
	decoded, err := strconv.ParseUint(suffix, 16, 32)
	if err != nil || decoded == 0 {
		return false
	}
	return decoded&^uint64(sysctlControlMaskCeiling()) == 0
}

type SysctlCore interface {
	SysctlGet(key string) (string, error)
	SysctlCompareSet(key, expected, desired string) error
	HardeningProfileState() (string, error)
	HardeningProfileCompareSet(expected, desired string) error
}

func NewSysctlTransactionApplier(core SysctlCore) *SysctlTransactionApplier {
	defaults := settings.DefaultHardeningFabricSettings(settings.Config{}, "").Sysctl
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
