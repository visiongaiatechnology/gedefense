// Package testmode implements the pure policy, validation and runtime state of
// GeDefense's TTL-bounded block_without_ban test mode.
//
// Layer 2a (leaf infrastructure): the package imports only the Go standard
// library and Layer 1 (internal/config). It must never import package main,
// internal/settings, internal/policy, internal/state or any Layer-2 peer.
//
// Test mode never disables detection, incidents, evidence or any other
// enforcement layer. It suppresses only the persistent IP-ban mutation for
// explicitly listed, TTL-bounded test targets. The package deliberately keeps
// no dependency on RuntimeSettings, State, APIServer or KineticResponseEngine:
// those remain in package main as thin adapter methods so the security decision
// (may a persistent IP ban for this target be withheld right now?) stays
// independent from the engine that asks it and is directly unit-testable.
package testmode
