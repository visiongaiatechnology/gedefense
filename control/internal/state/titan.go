// STATUS: DIAMANT VGT SUPREME
//
// Titan status contracts, Wave 3/State-Hub S3b (Layer 2c).
//
// The five Titan status DTOs moved verbatim from the root composition
// (control/titan.go: TitanSensorStatus, TitanTrustCounts,
// TitanCorrelationCounts, TitanStatus; control/xdr_types.go:
// TitanExecStatus). Field names, JSON tags, field order and existing comments
// are unchanged; the structs carry no methods and no unexported fields. The
// config-owned TitanMode stays a type alias: TitanStatus.Mode keeps the exact
// config.TitanMode field type, not a plain string. The historical package-main
// names stay type aliases in control/titan.go and control/xdr_types.go itself
// (alias anchor A): one struct, byte-identical JSON wire format, no copy.
// TitanTrustState, TitanCorrelation, TitanChangeType, TitanEvent, the policy
// compiler, TitanEngine and TitanExecKernelView stay in the root composition.
package state

import (
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
)

// TitanMode is the config-owned Titan policy mode. It is an alias, not a new
// defined type: config.TitanMode, the root facade and this spelling are the
// same type, so TitanStatus.Mode keeps the pre-move field type.
type TitanMode = config.TitanMode

type TitanSensorStatus struct {
	State              string     `json:"state"`
	LastObservationUTC *time.Time `json:"last_observation_utc"`
	Error              string     `json:"error"`
}

type TitanTrustCounts struct {
	Authorized  int `json:"AUTHORIZED"`
	Tolerated   int `json:"TOLERATED"`
	Unexpected  int `json:"UNEXPECTED"`
	Compromised int `json:"COMPROMISED"`
}

type TitanCorrelationCounts struct {
	Observed int `json:"OBSERVED"`
	Temporal int `json:"TEMPORAL"`
	None     int `json:"NONE"`
}

// TitanStatus is the contract of GET /api/v1/titan/status and Snapshot.Titan.
type TitanStatus struct {
	Version         string                 `json:"version"`
	Mode            TitanMode              `json:"mode"`
	Armed           bool                   `json:"armed"`
	AutoContain     bool                   `json:"auto_contain"`
	Trust           TitanTrustCounts       `json:"trust"`
	Correlation     TitanCorrelationCounts `json:"correlation"`
	EventsTotal     uint64                 `json:"events_total"`
	OpenFindings    int                    `json:"open_findings"`
	QuarantineCount int                    `json:"quarantine_count"`
	Sensor          TitanSensorStatus      `json:"sensor"`
	UpdatedUTC      time.Time              `json:"updated_utc"`
}

// TitanExecStatus is the small Titan exec-gate projection attached to
// GET /api/v1/status. It never claims enforcement: sensor_state is derived from
// the syncer state and the kernel facts the core reported.
type TitanExecStatus struct {
	State       string `json:"state"`
	SensorState string `json:"sensor_state"`
	Capability  string `json:"capability"`
	Enabled     bool   `json:"enabled"`
	Mode        string `json:"mode"`
	Path        string `json:"path"`
	LSM         string `json:"lsm"`
	Offsets     string `json:"offsets"`
	Entries     int    `json:"entries"`
	Scopes      int    `json:"scopes"`
	EventsTotal uint64 `json:"events_total"`
	Denies      uint64 `json:"denies"`
	Audits      uint64 `json:"audits"`
	Dropped     uint64 `json:"dropped"`
	ParseErrors uint64 `json:"parse_errors"`
	Incidents   uint64 `json:"incidents"`
}
