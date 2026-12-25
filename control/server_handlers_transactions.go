// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package main

// Reversible security transactions, quarantine and Gaia Cells handlers
// delegating to internal/httpapi.

import (
	"encoding/json"
	"net/http"

	"github.com/visiongaiatechnology/gedefense/control/internal/httpapi"
)

type apiTransactionHost struct{ s *APIServer }

func (h apiTransactionHost) HasTransactions() bool {
	return h.s != nil && h.s.state != nil && h.s.state.Transactions() != nil
}
func (h apiTransactionHost) HasCells() bool {
	return h.s != nil && h.s.state != nil && h.s.state.Cells() != nil
}
func (h apiTransactionHost) Status(limit int) any {
	return h.s.state.Transactions().Status(limit)
}
func (h apiTransactionHost) QuarantineStatus() any {
	return h.s.state.Transactions().QuarantineStatus()
}
func (h apiTransactionHost) CellsStatus(refresh bool) any {
	return h.s.state.Cells().Status(refresh)
}
func (h apiTransactionHost) PreviewQuarantine(path, reason string) (httpapi.TransactionSummary, error) {
	payload, err := json.Marshal(quarantineRequest{Path: path})
	if err != nil {
		return httpapi.TransactionSummary{}, err
	}
	tx, err := h.s.state.Transactions().Preview(quarantineTransactionType, "Quarantine file", reason, payload)
	return httpapi.TransactionSummary{ID: tx.ID, Type: tx.Type, Body: tx}, err
}
func (h apiTransactionHost) PreviewCell(uuid string, generation, cgroupID uint64, action, reason string) (httpapi.TransactionSummary, error) {
	payload, err := json.Marshal(cellIsolationRequest{
		UUID: uuid, Generation: generation, CgroupID: cgroupID, Action: action,
	})
	if err != nil {
		return httpapi.TransactionSummary{}, err
	}
	tx, err := h.s.state.Transactions().Preview(cellTransactionType, "Gaia Cell "+action, reason, payload)
	return httpapi.TransactionSummary{ID: tx.ID, Type: tx.Type, Body: tx}, err
}
func (h apiTransactionHost) Preview(txType, summary, reason string, payload json.RawMessage) (httpapi.TransactionSummary, error) {
	tx, err := h.s.state.Transactions().Preview(txType, summary, reason, payload)
	return httpapi.TransactionSummary{ID: tx.ID, Type: tx.Type, Body: tx}, err
}
func (h apiTransactionHost) ValidTransactionID(id string) bool { return validTransactionID(id) }
func (h apiTransactionHost) Apply(id, confirmation string) (httpapi.TransactionSummary, error) {
	tx, err := h.s.state.Transactions().Apply(id, confirmation)
	return httpapi.TransactionSummary{ID: tx.ID, Type: tx.Type, Body: tx}, err
}
func (h apiTransactionHost) Reverse(id, confirmation string) (httpapi.TransactionSummary, error) {
	tx, err := h.s.state.Transactions().Reverse(id, confirmation)
	return httpapi.TransactionSummary{ID: tx.ID, Type: tx.Type, Body: tx}, err
}
func (h apiTransactionHost) AddEvent(ev Event) { h.s.state.AddEvent(ev) }

func (s *APIServer) transactionStatus(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleTransactionStatus(apiTransactionHost{s: s}, w, r)
}
func (s *APIServer) quarantineStatus(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleQuarantineStatus(apiTransactionHost{s: s}, w, r)
}
func (s *APIServer) quarantinePreview(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleQuarantinePreview(apiTransactionHost{s: s}, w, r)
}
func (s *APIServer) cellsStatus(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleCellsStatus(apiTransactionHost{s: s}, w, r)
}
func (s *APIServer) cellsPreview(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleCellsPreview(apiTransactionHost{s: s}, w, r)
}
func (s *APIServer) transactionPreview(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleTransactionPreview(apiTransactionHost{s: s}, w, r)
}
func (s *APIServer) transactionApply(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleTransactionApply(apiTransactionHost{s: s}, w, r)
}
func (s *APIServer) transactionReverse(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleTransactionReverse(apiTransactionHost{s: s}, w, r)
}
