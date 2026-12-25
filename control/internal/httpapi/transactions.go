// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package httpapi

import (
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// TransactionSummary carries the metadata needed to emit events for a preview/apply/reverse.
type TransactionSummary struct {
	ID   string
	Type string
	Body any
}

// TransactionHost is the narrow Layer-4 port for transaction, quarantine and Gaia Cells handlers.
type TransactionHost interface {
	HasTransactions() bool
	HasCells() bool
	Status(limit int) any
	QuarantineStatus() any
	CellsStatus(refresh bool) any
	PreviewQuarantine(path, reason string) (TransactionSummary, error)
	PreviewCell(uuid string, generation, cgroupID uint64, action, reason string) (TransactionSummary, error)
	Preview(txType, summary, reason string, payload json.RawMessage) (TransactionSummary, error)
	ValidTransactionID(id string) bool
	Apply(id, confirmation string) (TransactionSummary, error)
	Reverse(id, confirmation string) (TransactionSummary, error)
	AddEvent(ev state.Event)
}

// HandleTransactionStatus serves GET /api/v1/transactions.
func HandleTransactionStatus(host TransactionHost, w http.ResponseWriter, r *http.Request) {
	if host == nil || !host.HasTransactions() {
		apiError(w, http.StatusServiceUnavailable, "transaction engine unavailable", nil)
		return
	}
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 500 {
			apiError(w, http.StatusBadRequest, "transaction limit is invalid", nil)
			return
		}
		limit = parsed
	}
	writeJSON(w, http.StatusOK, host.Status(limit))
}

// HandleQuarantineStatus serves GET /api/v1/quarantine.
func HandleQuarantineStatus(host TransactionHost, w http.ResponseWriter, _ *http.Request) {
	if host == nil || !host.HasTransactions() {
		apiError(w, http.StatusServiceUnavailable, "quarantine unavailable", nil)
		return
	}
	writeJSON(w, http.StatusOK, host.QuarantineStatus())
}

// HandleQuarantinePreview serves POST /api/v1/quarantine/preview.
func HandleQuarantinePreview(host TransactionHost, w http.ResponseWriter, r *http.Request) {
	if host == nil || !host.HasTransactions() {
		apiError(w, http.StatusServiceUnavailable, "quarantine unavailable", nil)
		return
	}
	var request struct {
		Path   string `json:"path"`
		Reason string `json:"reason"`
	}
	if err := decodeStrictJSON(w, r, 8<<10, &request); err != nil {
		apiError(w, http.StatusBadRequest, "invalid quarantine preview request", err)
		return
	}
	tx, err := host.PreviewQuarantine(request.Path, request.Reason)
	if err != nil {
		apiError(w, http.StatusConflict, "quarantine preview rejected", err)
		return
	}
	host.AddEvent(state.Event{
		Severity: "high", Kind: "quarantine.previewed", Source: "operator",
		Message: "File quarantine preview committed with immutable identity",
		Target:  tx.ID,
	})
	writeJSON(w, http.StatusCreated, tx.Body)
}

// HandleCellsStatus serves GET /api/v1/cells.
func HandleCellsStatus(host TransactionHost, w http.ResponseWriter, _ *http.Request) {
	if host == nil || !host.HasCells() {
		apiError(w, http.StatusServiceUnavailable, "Gaia Cells adapter unavailable", nil)
		return
	}
	writeJSON(w, http.StatusOK, host.CellsStatus(true))
}

// HandleCellsPreview serves POST /api/v1/cells/preview.
func HandleCellsPreview(host TransactionHost, w http.ResponseWriter, r *http.Request) {
	if host == nil || !host.HasTransactions() {
		apiError(w, http.StatusServiceUnavailable, "transaction engine unavailable", nil)
		return
	}
	var request struct {
		UUID       string `json:"uuid"`
		Generation uint64 `json:"generation"`
		CgroupID   uint64 `json:"cgroup_id"`
		Action     string `json:"action"`
		Reason     string `json:"reason"`
	}
	if err := decodeStrictJSON(w, r, 8<<10, &request); err != nil {
		apiError(w, http.StatusBadRequest, "invalid Gaia Cell preview request", err)
		return
	}
	tx, err := host.PreviewCell(request.UUID, request.Generation, request.CgroupID, request.Action, request.Reason)
	if err != nil {
		apiError(w, http.StatusConflict, "Gaia Cell preview rejected", err)
		return
	}
	host.AddEvent(state.Event{
		Severity: "high", Kind: "cell.isolation_previewed", Source: "operator",
		Message: "Gaia Cell isolation preview bound to immutable cgroup identity",
		Target:  tx.ID + " " + request.UUID,
	})
	writeJSON(w, http.StatusCreated, tx.Body)
}

// HandleTransactionPreview serves POST /api/v1/transactions/preview.
func HandleTransactionPreview(host TransactionHost, w http.ResponseWriter, r *http.Request) {
	if host == nil || !host.HasTransactions() {
		apiError(w, http.StatusServiceUnavailable, "transaction engine unavailable", nil)
		return
	}
	var request struct {
		Type    string          `json:"type"`
		Summary string          `json:"summary"`
		Reason  string          `json:"reason"`
		Payload json.RawMessage `json:"payload"`
	}
	if err := decodeStrictJSON(w, r, 32<<10, &request); err != nil {
		apiError(w, http.StatusBadRequest, "invalid transaction preview request", err)
		return
	}
	tx, err := host.Preview(request.Type, request.Summary, request.Reason, request.Payload)
	if err != nil {
		apiError(w, http.StatusConflict, "transaction preview rejected", err)
		return
	}
	host.AddEvent(state.Event{
		Severity: "info", Kind: "transaction.previewed", Source: "operator",
		Message: "Reversible security transaction preview committed",
		Target:  tx.ID + " " + tx.Type,
	})
	writeJSON(w, http.StatusCreated, tx.Body)
}

// HandleTransactionApply serves POST /api/v1/transactions/{id}/apply.
func HandleTransactionApply(host TransactionHost, w http.ResponseWriter, r *http.Request) {
	if host == nil || !host.HasTransactions() {
		apiError(w, http.StatusServiceUnavailable, "transaction engine unavailable", nil)
		return
	}
	id := r.PathValue("id")
	if !host.ValidTransactionID(id) {
		apiError(w, http.StatusBadRequest, "transaction identifier is invalid", nil)
		return
	}
	var request struct {
		Confirmation string `json:"confirmation"`
	}
	if err := decodeStrictJSON(w, r, 4<<10, &request); err != nil {
		apiError(w, http.StatusBadRequest, "invalid transaction apply request", err)
		return
	}
	tx, err := host.Apply(id, request.Confirmation)
	if err != nil {
		apiError(w, http.StatusConflict, "transaction apply rejected", err)
		return
	}
	host.AddEvent(state.Event{
		Severity: "high", Kind: "transaction.applied", Source: "operator",
		Message: "Security transaction applied and verified",
		Target:  tx.ID + " " + tx.Type,
	})
	writeJSON(w, http.StatusOK, tx.Body)
}

// HandleTransactionReverse serves POST /api/v1/transactions/{id}/reverse.
func HandleTransactionReverse(host TransactionHost, w http.ResponseWriter, r *http.Request) {
	if host == nil || !host.HasTransactions() {
		apiError(w, http.StatusServiceUnavailable, "transaction engine unavailable", nil)
		return
	}
	id := r.PathValue("id")
	if !host.ValidTransactionID(id) {
		apiError(w, http.StatusBadRequest, "transaction identifier is invalid", nil)
		return
	}
	var request struct {
		Confirmation string `json:"confirmation"`
	}
	if err := decodeStrictJSON(w, r, 4<<10, &request); err != nil {
		apiError(w, http.StatusBadRequest, "invalid transaction reverse request", err)
		return
	}
	tx, err := host.Reverse(id, request.Confirmation)
	if err != nil {
		apiError(w, http.StatusConflict, "transaction reverse rejected", err)
		return
	}
	host.AddEvent(state.Event{
		Severity: "critical", Kind: "transaction.reversed", Source: "operator",
		Message: "Security transaction reversed and verified",
		Target:  tx.ID + " " + tx.Type,
	})
	writeJSON(w, http.StatusOK, tx.Body)
}
