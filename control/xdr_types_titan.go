// STATUS: DIAMANT VGT SUPREME
package main

import (
	"time"

	statecore "github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// TitanExecStatus is the small Titan exec-gate projection attached to
// GET /api/v1/status. It never claims enforcement: sensor_state is derived from
// the syncer state and the kernel facts the core reported.
type TitanExecStatus = statecore.TitanExecStatus

// TitanExecKernelView carries the kernel-side facts and the last health sample.
// HealthAt is nil until a TITAN_EXEC_HEALTH answer arrived; HealthError and
// DrainError name a failure instead of hiding it behind a zero counter row.
type TitanExecKernelView struct {
	Path        string              `json:"path"`
	LSM         string              `json:"lsm"`
	Offsets     string              `json:"offsets"`
	Entries     int                 `json:"entries"`
	Scopes      int                 `json:"scopes"`
	Health      CoreTitanExecHealth `json:"health"`
	HealthAt    *time.Time          `json:"health_at,omitempty"`
	HealthError string              `json:"health_error,omitempty"`
	DrainError  string              `json:"drain_error,omitempty"`
}

// TitanExecEventCountersView is the bounded ingestion counter projection.
type TitanExecEventCountersView struct {
	EventsTotal uint64 `json:"events_total"`
	Denies      uint64 `json:"denies"`
	Audits      uint64 `json:"audits"`
	Dropped     uint64 `json:"dropped"`
	ParseErrors uint64 `json:"parse_errors"`
	Incidents   uint64 `json:"incidents"`
}

// TitanExecStatusView is the GET /api/v1/titan/exec/status payload: the sync
// state, the kernel facts and health, and the ingestion counters in one read.
type TitanExecStatusView struct {
	State        string                     `json:"state"`
	SensorState  string                     `json:"sensor_state"`
	Capability   string                     `json:"capability"`
	Sync         TitanExecSyncStatus        `json:"sync"`
	Kernel       TitanExecKernelView        `json:"kernel"`
	Counters     TitanExecEventCountersView `json:"counters"`
	HistoryLimit int                        `json:"history_limit"`
}

// TitanExecEventView is one decoded §3.3 record as the read-only API exposes it.
// The comm is already validated to printable ASCII by the parser, so it cannot
// forge separators or lines in an operator surface.
type TitanExecEventView struct {
	CgroupID   uint64 `json:"cgroup_id"`
	TsNS       uint64 `json:"ts_ns"`
	Dev        uint32 `json:"dev"`
	InodeMode  uint32 `json:"inode_mode"`
	Ino        uint64 `json:"ino"`
	Generation uint32 `json:"generation"`
	PID        uint32 `json:"pid"`
	TGID       uint32 `json:"tgid"`
	UID        uint32 `json:"uid"`
	GID        uint32 `json:"gid"`
	Prot       uint32 `json:"prot"`
	FFlags     uint32 `json:"f_flags"`
	Hook       uint8  `json:"hook"`
	Action     uint8  `json:"action"`
	Reason     uint8  `json:"reason"`
	Flags      uint8  `json:"flags"`
	Comm       string `json:"comm"`
	RuleID     string `json:"rule_id"`
}

// TitanExecEventsView is the bounded GET /api/v1/titan/exec/events payload. It
// carries the most recent events (newest first) and never more than the history
// limit; Available names how many events the bounded history currently holds.
type TitanExecEventsView struct {
	Events       []TitanExecEventView       `json:"events"`
	Limit        int                        `json:"limit"`
	Available    int                        `json:"available"`
	HistoryLimit int                        `json:"history_limit"`
	Counters     TitanExecEventCountersView `json:"counters"`
}
