package main

// POINT 4 / P4-T2: the operator API of the Out-of-Band Witness
// (docs/POINT4-WITNESS.md §7).
//
// Every route is registered through s.auth, so authentication, the
// X-VGT-Request-ID replay guard and the evidence gate apply exactly as they do to
// every other operator mutation. The read-only surfaces (status, export) expose a
// bounded projection without a path, endpoint, token or key. The push route adds
// a typed confirmation phrase and a dedicated rate budget on top of the shared
// budget, so intent and restraint are both proven before a checkpoint leaves the
// host.
//
// Welle 3D-2 (S4c): this file is handler-only. The engine (status projection,
// checkpoint/push cycle, equivocation detector, outbox, client, export/import)
// lives in control/internal/witness; the handlers below call its exported API.

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/witness"
)

const (
	// witnessPushConfirmation proves operator intent for the one route that sends
	// evidence off the host.
	witnessPushConfirmation = "PUSH WITNESS"
	// witnessMutationMaxBytes bounds a witness request body.
	witnessMutationMaxBytes = 8 << 10
	// witnessImportMaxBytes bounds an imported receipt document.
	witnessImportMaxBytes = 16 << 10
)

// AttachWitness wires the witness engine into this server. The engine is
// optional: without it the status endpoint reports an honest unavailable state
// and every mutation is refused instead of dereferencing nil.
func (s *APIServer) AttachWitness(engine *witness.WitnessEngine) {
	s.witness = engine
	if s.witnessLimiter == nil {
		// One operator click is fine; a loop of pushes is not.
		s.witnessLimiter = NewRateLimiter(12, 4)
	}
}

// witnessStatus serves GET /api/v1/witness/status: read-only and bounded.
func (s *APIServer) witnessStatus(w http.ResponseWriter, _ *http.Request) {
	if s.witness == nil {
		writeJSON(w, http.StatusOK, witness.UnavailableStatus())
		return
	}
	writeJSON(w, http.StatusOK, s.witness.StatusView())
}

// witnessExport serves GET /api/v1/witness/export: the deterministic JSON export
// plus its compact vgtw1 form. It is read-only for the host; creating the signed
// checkpoint is the only write and it is recorded as witness.export_created.
func (s *APIServer) witnessExport(w http.ResponseWriter, r *http.Request) {
	if s.witness == nil {
		writeWitnessRefusal(w, http.StatusConflict, "witness is not wired into this control plane")
		return
	}
	document, err := s.witness.ExportDocument(r.Context())
	if err != nil {
		s.writeWitnessFailure(w, err)
		return
	}
	writeJSON(w, http.StatusOK, document)
}

// witnessCheckpoint serves POST /api/v1/witness/checkpoint: an operator-requested
// checkpoint. The authenticated mutation intent, the replay guard and the evidence
// gate already ran before this handler; the engine records the creation evidence.
func (s *APIServer) witnessCheckpoint(w http.ResponseWriter, r *http.Request) {
	if s.witness == nil {
		writeWitnessRefusal(w, http.StatusConflict, "witness is not wired into this control plane")
		return
	}
	if r.ContentLength > 0 {
		var in struct {
			Reason string `json:"reason"`
		}
		if err := decodeStrictJSON(w, r, witnessMutationMaxBytes, &in); err != nil {
			writeWitnessRefusal(w, http.StatusBadRequest, "invalid witness checkpoint request")
			return
		}
	}
	checkpoint, err := s.witness.CheckpointNow(r.Context())
	if err != nil {
		s.writeWitnessFailure(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"checkpoint": checkpoint, "status": s.witness.StatusView()})
}

// witnessPush serves POST /api/v1/witness/push. It requires the typed
// confirmation phrase, a fresh replay identifier (enforced by auth) and the
// dedicated push budget.
func (s *APIServer) witnessPush(w http.ResponseWriter, r *http.Request) {
	if s.witness == nil {
		writeWitnessRefusal(w, http.StatusConflict, "witness is not wired into this control plane")
		return
	}
	var in struct {
		Confirmation string `json:"confirmation"`
	}
	if err := decodeStrictJSON(w, r, witnessMutationMaxBytes, &in); err != nil {
		writeWitnessRefusal(w, http.StatusBadRequest, "invalid witness push request")
		return
	}
	if strings.TrimSpace(in.Confirmation) != witnessPushConfirmation {
		writeWitnessRefusal(w, http.StatusForbidden, "confirmation required: "+witnessPushConfirmation)
		return
	}
	if s.witnessLimiter == nil {
		s.witnessLimiter = NewRateLimiter(12, 4)
	}
	identity := "witness:" + remoteIdentity(r.RemoteAddr)
	if !s.witnessLimiter.Allow(identity, time.Now()) {
		w.Header().Set("Retry-After", "5")
		writeWitnessRefusal(w, http.StatusTooManyRequests, "witness push rate limit exceeded")
		return
	}
	receipt, err := s.witness.PushNow(r.Context())
	if err != nil {
		s.writeWitnessFailure(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"receipt": receipt, "status": s.witness.StatusView()})
}

// witnessChallenge serves POST /api/v1/witness/challenge: it fetches one fresh,
// bounded, single-use nonce from the configured witness. It is operator-only and
// never returns a transport detail.
func (s *APIServer) witnessChallenge(w http.ResponseWriter, r *http.Request) {
	if s.witness == nil {
		writeWitnessRefusal(w, http.StatusConflict, "witness is not wired into this control plane")
		return
	}
	challenge, err := s.witness.Challenge(r.Context())
	if err != nil {
		s.writeWitnessFailure(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"challenge": challenge, "ttl_seconds": s.witness.NonceTTLSeconds()})
}

// witnessImport serves POST /api/v1/witness/import: only a signed witness
// receipt (or a {receipt: ...} envelope) is accepted. A rejection names a
// bounded reason and is recorded as witness.import_rejected.
func (s *APIServer) witnessImport(w http.ResponseWriter, r *http.Request) {
	if s.witness == nil {
		writeWitnessRefusal(w, http.StatusConflict, "witness is not wired into this control plane")
		return
	}
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(strings.ToLower(strings.TrimSpace(ct)), "application/json") {
		writeWitnessRefusal(w, http.StatusBadRequest, "Content-Type must be application/json")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, witnessImportMaxBytes)
	raw, err := io.ReadAll(io.LimitReader(r.Body, witnessImportMaxBytes+1))
	if err != nil || len(raw) == 0 || len(raw) > witnessImportMaxBytes {
		writeWitnessRefusal(w, http.StatusBadRequest, "witness import body is empty or oversized")
		return
	}
	receipt, err := s.witness.ImportReceipt(r.Context(), raw)
	if err != nil {
		if errors.Is(err, witness.ErrWitnessDisabled) {
			writeWitnessRefusal(w, http.StatusConflict, "witness is disabled")
			return
		}
		var syntax *json.SyntaxError
		if errors.As(err, &syntax) {
			writeWitnessRefusal(w, http.StatusBadRequest, "witness import body is not valid JSON")
			return
		}
		writeWitnessRefusal(w, http.StatusConflict, "witness import rejected")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"accepted": true, "receipt": receipt, "status": s.witness.StatusView()})
}

// writeWitnessFailure maps an engine error onto a stable status without ever
// publishing internal detail.
func (s *APIServer) writeWitnessFailure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, witness.ErrWitnessDisabled):
		writeWitnessRefusal(w, http.StatusConflict, "witness is disabled")
	case errors.Is(err, witness.ErrWitnessOutboxFull):
		writeWitnessRefusal(w, http.StatusConflict, "witness outbox is full; no new checkpoint is created")
	case errors.Is(err, witness.ErrWitnessBusy):
		writeWitnessRefusal(w, http.StatusConflict, "a witness cycle is already running")
	default:
		writeWitnessRefusal(w, http.StatusServiceUnavailable, "witness operation could not be completed")
	}
}

// writeWitnessRefusal answers with a bounded, actionable reason.
func writeWitnessRefusal(w http.ResponseWriter, status int, reason string) {
	writeJSON(w, status, map[string]string{"error": witness.BoundText(reason, witness.MaxReasonBytes)})
}
