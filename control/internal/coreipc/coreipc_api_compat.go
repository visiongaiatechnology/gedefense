// STATUS: DIAMANT VGT SUPREME
package coreipc

// Compatibility exports for the package-main facade (Welle 2A). The historical
// lower-case names stay unexported inside this package; these thin exported
// constants, error aliases and wrappers let control/coreipc_compat*.go keep the
// old package-main names for not-yet-migrated callers and tests. They add no
// validation logic and are removed in Welle 5.

const CellLSMDenyNonUnixSocket = cellLSMDenyNonUnixSocket

func CoreIPCMAC(key []byte, fields ...string) string { return coreIPCMAC(key, fields...) }

const CoreIPCMACBytes = coreIPCMACBytes
const CoreIPCMACDomain = coreIPCMACDomain
const CoreIPCMACHexLen = coreIPCMACHexLen

func CoreMAC(key []byte, fields ...string) string { return coreMAC(key, fields...) }

const CoreProtocol = coreProtocol
const CoreProtocolLegacy = coreProtocolLegacy
const CrossViewModuleDetail = crossViewModuleDetail

func CrossViewPackageDBValid(token string) bool { return crossViewPackageDBValid(token) }

const CrossViewTaintMask = crossViewTaintMask

var ErrCoreIPCMACLength = errCoreIPCMACLength
var ErrCoreIPCProtocolMismatch = errCoreIPCProtocolMismatch

const LockdownCoreVersion = lockdownCoreVersion
const LockdownMaxUnsupportedPhases = lockdownMaxUnsupportedPhases

func LockdownModeToken(mode string) (string, error)     { return lockdownModeToken(mode) }
func LockdownReasonToken(reason string) (string, error) { return lockdownReasonToken(reason) }
func LockdownSourceToken(source string) (string, error) { return lockdownSourceToken(source) }
func MapSecCritCommandError(err error) error            { return mapSecCritCommandError(err) }
func MapSelfGuardCommandError(err error) error          { return mapSelfGuardCommandError(err) }

const MaxBpfGuardEventsPerResponse = maxBpfGuardEventsPerResponse
const MaxBpfGuardPayloadBytes = maxBpfGuardPayloadBytes
const MaxBpfGuardStatusBytes = maxBpfGuardStatusBytes
const MaxCoreIngressEventsPerResponse = maxCoreIngressEventsPerResponse
const MaxCoreResponseBytes = maxCoreResponseBytes
const MaxCoreResponsePayloadBytes = maxCoreResponsePayloadBytes
const MaxCredGuardEventsPerResponse = maxCredGuardEventsPerResponse
const MaxCredGuardPayloadBytes = maxCredGuardPayloadBytes
const MaxCrossViewEventsPerResponse = maxCrossViewEventsPerResponse
const MaxCrossViewPayloadBytes = maxCrossViewPayloadBytes
const MaxCrossViewRecordBytes = maxCrossViewRecordBytes
const MaxCrossViewReportBytes = maxCrossViewReportBytes
const MaxCrossViewStatusBytes = maxCrossViewStatusBytes
const MaxDnsCommBytes = maxDnsCommBytes
const MaxDnsEventsPerResponse = maxDnsEventsPerResponse
const MaxDnsFQDNLength = maxDnsFQDNLength
const MaxDnsPayloadBytes = maxDnsPayloadBytes
const MaxDnsQueryNameBytes = maxDnsQueryNameBytes
const MaxDnsStatusBytes = maxDnsStatusBytes
const MaxExecArgvEventsPerResponse = maxExecArgvEventsPerResponse
const MaxExecInodeEventsPerResponse = maxExecInodeEventsPerResponse
const MaxExecInodePayloadBytes = maxExecInodePayloadBytes
const MaxExecInodeRecordBytes = maxExecInodeRecordBytes
const MaxExecInodeStatusBytes = maxExecInodeStatusBytes
const MaxKernelHookEventsPerResponse = maxKernelHookEventsPerResponse
const MaxKernelHookPayloadBytes = maxKernelHookPayloadBytes
const MaxKernelHookStatusBytes = maxKernelHookStatusBytes
const MaxKernelProbeEventsPerReply = maxKernelProbeEventsPerReply
const MaxLockdownEventsPerResponse = maxLockdownEventsPerResponse
const MaxLockdownPayloadBytes = maxLockdownPayloadBytes
const MaxPersistenceEventsPerResponse = maxPersistenceEventsPerResponse
const MaxPersistencePayloadBytes = maxPersistencePayloadBytes
const MaxPersistenceStatusBytes = maxPersistenceStatusBytes
const MaxRansomEventsPerResponse = maxRansomEventsPerResponse
const MaxRansomPayloadBytes = maxRansomPayloadBytes
const MaxSecCritCommBytes = maxSecCritCommBytes
const MaxSecCritEventsPerResponse = maxSecCritEventsPerResponse
const MaxSecCritExtraBytes = maxSecCritExtraBytes
const MaxSecCritPayloadBytes = maxSecCritPayloadBytes
const MaxSecCritStatusBytes = maxSecCritStatusBytes
const MaxSelfGuardCounter = maxSelfGuardCounter
const MaxSelfGuardDetailBytes = maxSelfGuardDetailBytes
const MaxSelfGuardEventsPerResponse = maxSelfGuardEventsPerResponse
const MaxSelfGuardPayloadBytes = maxSelfGuardPayloadBytes
const MaxSelfGuardPins = maxSelfGuardPins
const MaxSelfGuardStatusBytes = maxSelfGuardStatusBytes
const MaxStyxFlowEventsPerResponse = maxStyxFlowEventsPerResponse
const MaxStyxFlowPayloadBytes = maxStyxFlowPayloadBytes
const MaxStyxFlowRecordBytes = maxStyxFlowRecordBytes

func ParseBpfGuardEpoch(response string) (string, error) { return parseBpfGuardEpoch(response) }
func ParseCanaryBrokerStatus(response string) (CanaryBrokerStatus, error) {
	return parseCanaryBrokerStatus(response)
}
func ParseCanaryEvents(response string) (CanaryEventBatch, error) { return parseCanaryEvents(response) }
func ParseCoreBpfGuardEvents(response string) ([]CoreBpfGuardEvent, uint64, error) {
	return parseCoreBpfGuardEvents(response)
}
func ParseCoreBpfGuardStatus(response string) (CoreBpfGuardStatus, error) {
	return parseCoreBpfGuardStatus(response)
}
func ParseCoreCellLSMDenyEvents(response string) ([]CoreCellLSMDenyEvent, error) {
	return parseCoreCellLSMDenyEvents(response)
}
func ParseCoreCredGuardEvents(response string) ([]CoreCredGuardEvent, uint64, error) {
	return parseCoreCredGuardEvents(response)
}
func ParseCoreCredGuardStatus(response string) (CoreCredGuardStatus, error) {
	return parseCoreCredGuardStatus(response)
}
func ParseCoreCrossViewEvents(response string) ([]CoreCrossViewEvent, uint64, error) {
	return parseCoreCrossViewEvents(response)
}
func ParseCoreCrossViewReport(response string) (CoreCrossViewReport, error) {
	return parseCoreCrossViewReport(response)
}
func ParseCoreCrossViewStatus(response string) (CoreCrossViewStatus, error) {
	return parseCoreCrossViewStatus(response)
}
func ParseCoreDnsEvents(response string) ([]CoreDnsEvent, uint64, error) {
	return parseCoreDnsEvents(response)
}
func ParseCoreDnsStatus(response string) (CoreDnsStatus, error) { return parseCoreDnsStatus(response) }
func ParseCoreEgressDropEvents(response string) ([]CoreEgressDropEvent, error) {
	return parseCoreEgressDropEvents(response)
}
func ParseCoreExecArgvEvents(response string) ([]CoreExecArgvEvent, error) {
	return parseCoreExecArgvEvents(response)
}
func ParseCoreExecEvents(response string) ([]CoreExecEvent, error) {
	return parseCoreExecEvents(response)
}
func ParseCoreExecInodeEvents(response string) ([]CoreExecInodeEvent, uint64, error) {
	return parseCoreExecInodeEvents(response)
}
func ParseCoreExecInodeStatus(response string) (CoreExecInodeStatus, error) {
	return parseCoreExecInodeStatus(response)
}
func ParseCoreIngressEvents(response string) ([]CoreIngressEvent, error) {
	return parseCoreIngressEvents(response)
}
func ParseCoreIngressHealth(response string) (CoreIngressHealth, error) {
	return parseCoreIngressHealth(response)
}
func ParseCoreKernelHookEvents(response string) ([]CoreKernelHookEvent, uint64, error) {
	return parseCoreKernelHookEvents(response)
}
func ParseCoreKernelHookStatus(response string) (CoreKernelHookStatus, error) {
	return parseCoreKernelHookStatus(response)
}
func ParseCoreKernelProbeEvents(response string) ([]CoreKernelProbeEvent, error) {
	return parseCoreKernelProbeEvents(response)
}
func ParseCoreLockdownHealth(payload string) (CoreLockdownHealth, error) {
	return parseCoreLockdownHealth(payload)
}
func ParseCoreLockdownStatus(payload string) (CoreLockdownStatus, error) {
	return parseCoreLockdownStatus(payload)
}
func ParseCoreLockdownTrigger(payload string) (CoreLockdownTriggerResult, error) {
	return parseCoreLockdownTrigger(payload)
}
func ParseCoreMalwareEvents(response string) (CoreMalwareEventBatch, error) {
	return parseCoreMalwareEvents(response)
}
func ParseCorePersistenceEvents(response string) ([]CorePersistenceEvent, uint64, error) {
	return parseCorePersistenceEvents(response)
}
func ParseCorePersistenceStatus(response string) (CorePersistenceStatus, error) {
	return parseCorePersistenceStatus(response)
}
func ParseCoreRansomEvents(response string) ([]CoreRansomEvent, uint64, error) {
	return parseCoreRansomEvents(response)
}
func ParseCoreRansomStatus(response string) (CoreRansomStatus, error) {
	return parseCoreRansomStatus(response)
}
func ParseCoreResponse(response, nonce string, key []byte) (string, error) {
	return parseCoreResponse(response, nonce, key)
}
func ParseCoreSecCritEvent(record string) (CoreSecCritEvent, error) {
	return parseCoreSecCritEvent(record)
}
func ParseCoreSecCritEvents(response string) ([]CoreSecCritEvent, uint64, error) {
	return parseCoreSecCritEvents(response)
}
func ParseCoreSecCritStatus(response string) (CoreSecCritStatus, error) {
	return parseCoreSecCritStatus(response)
}
func ParseCoreSelfGuardSetResponse(enabled bool, response string) error {
	return parseCoreSelfGuardSetResponse(enabled, response)
}
func ParseCoreSelfGuardStatus(response string) (CoreSelfGuardStatus, error) {
	return parseCoreSelfGuardStatus(response)
}
func ParseCoreSelfTamperEvents(response string) ([]CoreSelfTamperEvent, uint64, error) {
	return parseCoreSelfTamperEvents(response)
}
func ParseCoreStyxFlowEvents(response string) ([]CoreStyxFlowEvent, uint64, error) {
	return parseCoreStyxFlowEvents(response)
}
func ParseCoreStyxFlowHealth(response string) (CoreStyxFlowHealth, error) {
	return parseCoreStyxFlowHealth(response)
}
func ParseCoreStyxIngressStatus(response string) (CoreStyxIngressStatus, error) {
	return parseCoreStyxIngressStatus(response)
}
func ParseKernelHookEpoch(response string) (string, error) { return parseKernelHookEpoch(response) }
func ParseMalwareScanResult(value string) (MalwareScanResult, error) {
	return parseMalwareScanResult(value)
}
func ParsePersistenceBaseline(response string) (CorePersistenceBaseline, error) {
	return parsePersistenceBaseline(response)
}
func ParseQuarantineIdentity(value string) (QuarantineIdentity, error) {
	return parseQuarantineIdentity(value)
}
func ParseSelfGuardUint(field string, bits int) (uint64, error) {
	return parseSelfGuardUint(field, bits)
}
func ParseStyxUint(field string, bits int) (uint64, error) { return parseStyxUint(field, bits) }
func ParseWorkerCrashSample(line string) (WorkerCrashSample, error) {
	return parseWorkerCrashSample(line)
}
func ParseWorkerGuardCoreStatus(response string) (WorkerGuardCoreStatus, error) {
	return parseWorkerGuardCoreStatus(response)
}
func PersistenceActionKnown(action uint8) bool { return persistenceActionKnown(action) }
func PersistenceClassKindValid(class uint8, kind uint8) bool {
	return persistenceClassKindValid(class, kind)
}
func PersistenceClassKnown(class uint8) bool          { return persistenceClassKnown(class) }
func PersistenceKindKnown(kind uint8) bool            { return persistenceKindKnown(kind) }
func ProtocolFieldValid(v string) bool                { return protocolFieldValid(v) }
func QuarantinePathToken(path string) (string, error) { return quarantinePathToken(path) }
func RandomNonce() (string, error)                    { return randomNonce() }
func StyxCanonicalCIDR(family uint8, cidr string) (string, error) {
	return styxCanonicalCIDR(family, cidr)
}

const TitanExecMaxBatchBytes = titanExecMaxBatchBytes
const TitanExecMaxBatchPaths = titanExecMaxBatchPaths

func ValidCanaryTargetPath(path string) bool    { return validCanaryTargetPath(path) }
func ValidLockdownEpoch(value string) bool      { return validLockdownEpoch(value) }
func ValidQuarantineObjectID(value string) bool { return validQuarantineObjectID(value) }
func ValidSysctlKey(key string) bool            { return validSysctlKey(key) }
func ValidSysctlToken(value string) bool        { return validSysctlToken(value) }
func ValidXDRRuleToken(rule string) bool        { return validXDRRuleToken(rule) }
func ValidateQuarantineIdentity(identity QuarantineIdentity) error {
	return validateQuarantineIdentity(identity)
}
func ParseCoreLockdownEvents(payload string) ([]CoreLockdownEvent, uint64, error) {
	return parseCoreLockdownEvents(payload)
}
