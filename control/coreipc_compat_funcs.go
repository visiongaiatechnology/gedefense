// Package-main compatibility wrappers for control/internal/coreipc (Welle 2A).
//
// Every historical package-main helper stays callable with its original name
// and signature; the bodies are thin delegations to the exported wrappers in
// internal/coreipc. No parser, MAC or validation logic is duplicated here.
package main

import "github.com/visiongaiatechnology/gedefense/control/internal/coreipc"

func BpfGuardHelperIDToBit(helperID uint32) uint32 { return coreipc.BpfGuardHelperIDToBit(helperID) }
func CrossViewDomainName(domain uint8) string      { return coreipc.CrossViewDomainName(domain) }
func CrossViewKindDomainValid(domain, kind uint8) bool {
	return coreipc.CrossViewKindDomainValid(domain, kind)
}
func CrossViewKindName(kind uint8) string                { return coreipc.CrossViewKindName(kind) }
func KernelHookActionName(action uint8) string           { return coreipc.KernelHookActionName(action) }
func KernelHookKindIsIoUring(kind uint8) bool            { return coreipc.KernelHookKindIsIoUring(kind) }
func KernelHookKindIsModule(kind uint8) bool             { return coreipc.KernelHookKindIsModule(kind) }
func KernelHookKindName(kind uint8) string               { return coreipc.KernelHookKindName(kind) }
func PersistenceClassName(class uint8) string            { return coreipc.PersistenceClassName(class) }
func PersistenceKindName(kind uint8) string              { return coreipc.PersistenceKindName(kind) }
func coreIPCMAC(key []byte, fields ...string) string     { return coreipc.CoreIPCMAC(key, fields...) }
func coreMAC(key []byte, fields ...string) string        { return coreipc.CoreMAC(key, fields...) }
func crossViewPackageDBValid(token string) bool          { return coreipc.CrossViewPackageDBValid(token) }
func lockdownModeToken(mode string) (string, error)      { return coreipc.LockdownModeToken(mode) }
func lockdownReasonToken(reason string) (string, error)  { return coreipc.LockdownReasonToken(reason) }
func lockdownSourceToken(source string) (string, error)  { return coreipc.LockdownSourceToken(source) }
func mapSecCritCommandError(err error) error             { return coreipc.MapSecCritCommandError(err) }
func mapSelfGuardCommandError(err error) error           { return coreipc.MapSelfGuardCommandError(err) }
func parseBpfGuardEpoch(response string) (string, error) { return coreipc.ParseBpfGuardEpoch(response) }
func parseCanaryBrokerStatus(response string) (CanaryBrokerStatus, error) {
	return coreipc.ParseCanaryBrokerStatus(response)
}
func parseCanaryEvents(response string) (CanaryEventBatch, error) {
	return coreipc.ParseCanaryEvents(response)
}
func parseCoreBpfGuardEvents(response string) ([]CoreBpfGuardEvent, uint64, error) {
	return coreipc.ParseCoreBpfGuardEvents(response)
}
func parseCoreBpfGuardStatus(response string) (CoreBpfGuardStatus, error) {
	return coreipc.ParseCoreBpfGuardStatus(response)
}
func parseCoreCellLSMDenyEvents(response string) ([]CoreCellLSMDenyEvent, error) {
	return coreipc.ParseCoreCellLSMDenyEvents(response)
}
func parseCoreCredGuardEvents(response string) ([]CoreCredGuardEvent, uint64, error) {
	return coreipc.ParseCoreCredGuardEvents(response)
}
func parseCoreCredGuardStatus(response string) (CoreCredGuardStatus, error) {
	return coreipc.ParseCoreCredGuardStatus(response)
}
func parseCoreCrossViewEvents(response string) ([]CoreCrossViewEvent, uint64, error) {
	return coreipc.ParseCoreCrossViewEvents(response)
}
func parseCoreCrossViewReport(response string) (CoreCrossViewReport, error) {
	return coreipc.ParseCoreCrossViewReport(response)
}
func parseCoreCrossViewStatus(response string) (CoreCrossViewStatus, error) {
	return coreipc.ParseCoreCrossViewStatus(response)
}
func parseCoreDnsEvents(response string) ([]CoreDnsEvent, uint64, error) {
	return coreipc.ParseCoreDnsEvents(response)
}
func parseCoreDnsStatus(response string) (CoreDnsStatus, error) {
	return coreipc.ParseCoreDnsStatus(response)
}
func parseCoreEgressDropEvents(response string) ([]CoreEgressDropEvent, error) {
	return coreipc.ParseCoreEgressDropEvents(response)
}
func parseCoreExecArgvEvents(response string) ([]CoreExecArgvEvent, error) {
	return coreipc.ParseCoreExecArgvEvents(response)
}
func parseCoreExecEvents(response string) ([]CoreExecEvent, error) {
	return coreipc.ParseCoreExecEvents(response)
}
func parseCoreExecInodeEvents(response string) ([]CoreExecInodeEvent, uint64, error) {
	return coreipc.ParseCoreExecInodeEvents(response)
}
func parseCoreExecInodeStatus(response string) (CoreExecInodeStatus, error) {
	return coreipc.ParseCoreExecInodeStatus(response)
}
func parseCoreIngressEvents(response string) ([]CoreIngressEvent, error) {
	return coreipc.ParseCoreIngressEvents(response)
}
func parseCoreIngressHealth(response string) (CoreIngressHealth, error) {
	return coreipc.ParseCoreIngressHealth(response)
}
func parseCoreKernelHookEvents(response string) ([]CoreKernelHookEvent, uint64, error) {
	return coreipc.ParseCoreKernelHookEvents(response)
}
func parseCoreKernelHookStatus(response string) (CoreKernelHookStatus, error) {
	return coreipc.ParseCoreKernelHookStatus(response)
}
func parseCoreKernelProbeEvents(response string) ([]CoreKernelProbeEvent, error) {
	return coreipc.ParseCoreKernelProbeEvents(response)
}
func parseCoreLockdownHealth(payload string) (CoreLockdownHealth, error) {
	return coreipc.ParseCoreLockdownHealth(payload)
}
func parseCoreLockdownStatus(payload string) (CoreLockdownStatus, error) {
	return coreipc.ParseCoreLockdownStatus(payload)
}
func parseCoreLockdownTrigger(payload string) (CoreLockdownTriggerResult, error) {
	return coreipc.ParseCoreLockdownTrigger(payload)
}
func parseCoreMalwareEvents(response string) (CoreMalwareEventBatch, error) {
	return coreipc.ParseCoreMalwareEvents(response)
}
func parseCorePersistenceEvents(response string) ([]CorePersistenceEvent, uint64, error) {
	return coreipc.ParseCorePersistenceEvents(response)
}
func parseCorePersistenceStatus(response string) (CorePersistenceStatus, error) {
	return coreipc.ParseCorePersistenceStatus(response)
}
func parseCoreRansomEvents(response string) ([]CoreRansomEvent, uint64, error) {
	return coreipc.ParseCoreRansomEvents(response)
}
func parseCoreRansomStatus(response string) (CoreRansomStatus, error) {
	return coreipc.ParseCoreRansomStatus(response)
}
func parseCoreResponse(response, nonce string, key []byte) (string, error) {
	return coreipc.ParseCoreResponse(response, nonce, key)
}
func parseCoreSecCritEvent(record string) (CoreSecCritEvent, error) {
	return coreipc.ParseCoreSecCritEvent(record)
}
func parseCoreSecCritEvents(response string) ([]CoreSecCritEvent, uint64, error) {
	return coreipc.ParseCoreSecCritEvents(response)
}
func parseCoreSecCritStatus(response string) (CoreSecCritStatus, error) {
	return coreipc.ParseCoreSecCritStatus(response)
}
func parseCoreSelfGuardSetResponse(enabled bool, response string) error {
	return coreipc.ParseCoreSelfGuardSetResponse(enabled, response)
}
func parseCoreSelfGuardStatus(response string) (CoreSelfGuardStatus, error) {
	return coreipc.ParseCoreSelfGuardStatus(response)
}
func parseCoreSelfTamperEvents(response string) ([]CoreSelfTamperEvent, uint64, error) {
	return coreipc.ParseCoreSelfTamperEvents(response)
}
func parseCoreStyxFlowEvents(response string) ([]CoreStyxFlowEvent, uint64, error) {
	return coreipc.ParseCoreStyxFlowEvents(response)
}
func parseCoreStyxFlowHealth(response string) (CoreStyxFlowHealth, error) {
	return coreipc.ParseCoreStyxFlowHealth(response)
}
func parseCoreStyxIngressStatus(response string) (CoreStyxIngressStatus, error) {
	return coreipc.ParseCoreStyxIngressStatus(response)
}
func parseKernelHookEpoch(response string) (string, error) {
	return coreipc.ParseKernelHookEpoch(response)
}
func parseMalwareScanResult(value string) (MalwareScanResult, error) {
	return coreipc.ParseMalwareScanResult(value)
}
func parsePersistenceBaseline(response string) (CorePersistenceBaseline, error) {
	return coreipc.ParsePersistenceBaseline(response)
}
func parseQuarantineIdentity(value string) (QuarantineIdentity, error) {
	return coreipc.ParseQuarantineIdentity(value)
}
func parseSelfGuardUint(field string, bits int) (uint64, error) {
	return coreipc.ParseSelfGuardUint(field, bits)
}
func parseStyxUint(field string, bits int) (uint64, error) { return coreipc.ParseStyxUint(field, bits) }
func parseWorkerCrashSample(line string) (WorkerCrashSample, error) {
	return coreipc.ParseWorkerCrashSample(line)
}
func parseWorkerGuardCoreStatus(response string) (WorkerGuardCoreStatus, error) {
	return coreipc.ParseWorkerGuardCoreStatus(response)
}
func persistenceActionKnown(action uint8) bool { return coreipc.PersistenceActionKnown(action) }
func persistenceClassKindValid(class uint8, kind uint8) bool {
	return coreipc.PersistenceClassKindValid(class, kind)
}
func persistenceClassKnown(class uint8) bool          { return coreipc.PersistenceClassKnown(class) }
func persistenceKindKnown(kind uint8) bool            { return coreipc.PersistenceKindKnown(kind) }
func protocolFieldValid(v string) bool                { return coreipc.ProtocolFieldValid(v) }
func quarantinePathToken(path string) (string, error) { return coreipc.QuarantinePathToken(path) }
func randomNonce() (string, error)                    { return coreipc.RandomNonce() }
func styxCanonicalCIDR(family uint8, cidr string) (string, error) {
	return coreipc.StyxCanonicalCIDR(family, cidr)
}
func validCanaryTargetPath(path string) bool    { return coreipc.ValidCanaryTargetPath(path) }
func validLockdownEpoch(value string) bool      { return coreipc.ValidLockdownEpoch(value) }
func validQuarantineObjectID(value string) bool { return coreipc.ValidQuarantineObjectID(value) }
func validSysctlKey(key string) bool            { return coreipc.ValidSysctlKey(key) }
func validSysctlToken(value string) bool        { return coreipc.ValidSysctlToken(value) }
func validXDRRuleToken(rule string) bool        { return coreipc.ValidXDRRuleToken(rule) }
func validateQuarantineIdentity(identity QuarantineIdentity) error {
	return coreipc.ValidateQuarantineIdentity(identity)
}
func parseCoreLockdownEvents(payload string) ([]CoreLockdownEvent, uint64, error) {
	return coreipc.ParseCoreLockdownEvents(payload)
}
