// STATUS: DIAMANT VGT SUPREME
package integrity

// Welle 4 / W4-I3a test-only aliases. Production code in internal/integrity uses
// settings.* and coreipc.* directly; these aliases exist only in test builds so
// the moved test bodies stay textually unchanged (scope §3.3). They add no
// production API and no production alias.

import (
	"github.com/visiongaiatechnology/gedefense/control/internal/coreipc"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

type Config = settings.Config

type HardeningPostureSettings = settings.HardeningPostureSettings

var sysctlControlDefinitions = settings.SysctlControlDefinitions

const sysctlControlReservedMaskBits = settings.SysctlControlReservedMaskBits

func defaultHardeningFabricSettings(cfg Config, storageDir string) settings.HardeningFabricSettings {
	return settings.DefaultHardeningFabricSettings(cfg, storageDir)
}

func validSysctlKey(key string) bool { return coreipc.ValidSysctlKey(key) }

func validSysctlToken(value string) bool { return coreipc.ValidSysctlToken(value) }

func containsString(items []string, want string) bool {
	for _, item := range items {
		if item == want {
			return true
		}
	}
	return false
}
