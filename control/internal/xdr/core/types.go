package core

type ProcessSample struct {
	PID         int
	PPID        int
	StartTicks  uint64
	UID         uint32
	GID         uint32
	Comm        string
	Exe         string
	ParentExe   string
	Cmdline     string
	CmdSHA256   string
	Cgroup      string
	Connections []NetConnection
}

type NetConnection struct {
	Protocol   string
	RemoteIP   string
	RemotePort uint16
	State      string
	Inode      string
}

type RuleMatch struct {
	ID              string
	Category        string
	Score           int
	Summary         string
	KillEligible    bool
	OperatorDefined bool
	AlertOnly       bool
	Remote          string
}

type XDRDecision struct {
	Score         int
	ResponseScore int
	RuleIDs       []string
	Categories    []string
	Summary       string
	Decision      string
	KillSignals   int
	Remote        string
}

// ------------------------------------------------------- Titan exec gate views
//
// POINT 1 / P1-T5: the bounded read-only projections of the kernel exec gate.
// Every field is a kernel or sync fact; none of them is derived from a secret,
// and every list is capped by the producer (event history: 64). The types live
// here because they describe XDR-visible state, not the ingestion machinery.

// Wave 3 / State-Hub S3b: TitanExecStatus moved to internal/state. The alias
// stays in this defining file (alias anchor A, not state_compat.go) so every
// root reference keeps the same file-level anchor and the JSON wire format
// stays byte-identical.
