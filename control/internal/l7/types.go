// STATUS: DIAMANT VGT SUPREME
package l7

import (
	"errors"
)

var (
	ErrL7ResourceLimit       = errors.New("l7 resource budget exceeded")
	ErrL7Unauthorized        = errors.New("l7 peer is not authorized")
	ErrL7UnsupportedEncoding = errors.New("l7 content encoding is unsupported")
)

const l7ProtocolVersion = 1

type L7Header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type L7InspectionRequest struct {
	Version       int        `json:"version"`
	RequestID     string     `json:"request_id,omitempty"`
	Method        string     `json:"method"`
	Scheme        string     `json:"scheme,omitempty"`
	Host          string     `json:"host"`
	URI           string     `json:"uri"`
	RemoteIP      string     `json:"remote_ip"`
	Headers       []L7Header `json:"headers,omitempty"`
	BodyBase64    string     `json:"body_base64,omitempty"`
	ServerPID     int        `json:"server_pid,omitempty"`
	ServerProcess string     `json:"server_process,omitempty"`
}

type L7Finding struct {
	RuleID          string `json:"rule_id"`
	Category        string `json:"category"`
	Severity        string `json:"severity"`
	Score           int    `json:"score"`
	Confidence      int    `json:"confidence"`
	Location        string `json:"location"`
	EvidenceSHA256  string `json:"evidence_sha256"`
	FingerprintType string `json:"fingerprint_type,omitempty"`
	Fingerprint     string `json:"fingerprint,omitempty"`
	Summary         string `json:"summary"`
}

type L7InspectionResponse struct {
	RequestID  string      `json:"request_id"`
	Decision   string      `json:"decision"`
	Score      int         `json:"score"`
	Confidence int         `json:"confidence"`
	Enforced   bool        `json:"enforced"`
	Reason     string      `json:"reason"`
	BodySHA256 string      `json:"body_sha256,omitempty"`
	Findings   []L7Finding `json:"findings"`
	// RetryAfterSeconds is set only for a pure rate-limit decision, so an inline
	// consumer can serve HTTP 429 with a deterministic Retry-After value instead
	// of mixing rate limiting into the security block (403) path. RateLimit also
	// flags the class without changing the historical "block" decision string,
	// because third-party socket producers only know the block vocabulary and a
	// new decision value would be a fail-open change for them.
	RetryAfterSeconds int  `json:"retry_after_seconds,omitempty"`
	RateLimit         bool `json:"rate_limit,omitempty"`
}

type L7TLSClientHelloRequest struct {
	Version           int    `json:"version"`
	ClientIP          string `json:"client_ip"`
	ClientHelloBase64 string `json:"client_hello_base64"`
}

type L7TLSClientHelloResponse struct {
	Decision string                `json:"decision"`
	Summary  TLSClientHelloSummary `json:"summary"`
	Findings []L7Finding           `json:"findings"`
}

// state.L7Status moved to internal/state in Wave 3/State-Hub S3d (l7_status.go and
// l7_attach.go). The historical package-main name stays a Go type alias here
// (alias anchor A, not state_compat.go), so the custom MarshalJSON, the
// attachment methods and the JSON wire bytes are the same defined type.

type l7Candidate struct {
	Location string
	Value    string
	// Depth is the number of decode layers applied to produce this candidate.
	// Depth >= 2 means the inspected value was multi-layer encoded, which is a
	// detection signal on its own (F-10 / CHAIN-008).
	Depth int
}

type NormalizedRequest struct {
	RequestID               string
	Method                  string
	Scheme                  string
	Host                    string
	Path                    string
	RatePath                string
	RemoteIP                string
	Headers                 map[string][]string
	Body                    []byte
	BodySHA256              string
	ContentType             string
	Candidates              []l7Candidate
	CandidateBytes          int
	CandidateBudgetExceeded bool
	// ExpandedChunks counts how many candidate chunks already consumed the full
	// recursive decode expansion. It bounds the decode cost of a large body
	// (M4.4) without dropping the request.
	ExpandedChunks int
	ServerPID      int
	ServerProcess  string
}
