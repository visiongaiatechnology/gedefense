// STATUS: DIAMANT VGT SUPREME
package sensors

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/secguard"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

type AirlockInspectionResult struct {
	IsClean           bool      `json:"is_clean"`
	DetectedMime      string    `json:"detected_mime"`
	DeclaredExtension string    `json:"declared_extension"`
	FileSize          int64     `json:"file_size"`
	SHA256            string    `json:"sha256"`
	RiskScore         int       `json:"risk_score"`
	ThreatType        string    `json:"threat_type,omitempty"`
	Sanitized         bool      `json:"sanitized"`
	Timestamp         time.Time `json:"timestamp"`
	// QuarantinePath is set when automatic quarantine staged a refused object.
	QuarantinePath  string `json:"quarantine_path,omitempty"`
	QuarantineError string `json:"quarantine_error,omitempty"`
}

// airlockPolicy is the administrable inspection and staging posture.
type airlockPolicy struct {
	enabled bool
	// published distinguishes "no policy has been handed to this inspector yet" from
	// "an administrator deliberately switched a detector off". Both would otherwise
	// be the false zero value, and the safe reading of the two is not the same one.
	published              bool
	quarantineDir          string
	maxFileSize            int64
	mimeMismatchAction     string
	polyglotDetection      bool
	svgActiveContent       bool
	executableUploadPolicy string
	autoQuarantine         bool
}

type AirlockInspector struct {
	mu            sync.RWMutex
	quarantineDir string
	maxFileSize   int64
	policy        airlockPolicy
}

func NewAirlockInspector(quarantineDir string, maxFileSize int64) (*AirlockInspector, error) {
	if maxFileSize <= 0 {
		maxFileSize = 100 << 20 // 100 MB limit
	}
	cleanDir := filepath.Clean(quarantineDir)
	return &AirlockInspector{
		quarantineDir: cleanDir,
		maxFileSize:   maxFileSize,
	}, nil
}

// DetectMagicType inspects the initial bytes to identify the true binary format.
func DetectMagicType(buf []byte) string {
	if len(buf) >= 8 && bytes.Equal(buf[:8], magicPNG) {
		return "image/png"
	}
	if len(buf) >= 3 && bytes.Equal(buf[:3], magicJPEG) {
		return "image/jpeg"
	}
	if len(buf) >= 6 && (bytes.Equal(buf[:6], magicGIF87) || bytes.Equal(buf[:6], magicGIF89)) {
		return "image/gif"
	}
	if len(buf) >= 12 && bytes.Equal(buf[:4], []byte("RIFF")) && bytes.Equal(buf[8:12], []byte("WEBP")) {
		return "image/webp"
	}
	if len(buf) >= 5 && bytes.Equal(buf[:5], magicPDF) {
		return "application/pdf"
	}
	if len(buf) >= 4 && bytes.Equal(buf[:4], magicZIP) {
		return "application/zip"
	}
	if len(buf) >= 4 && bytes.Equal(buf[:4], magicELF) {
		return "application/x-executable"
	}
	if len(buf) >= 2 && bytes.Equal(buf[:2], magicShebang) {
		return "text/x-shellscript"
	}
	trimmed := bytes.TrimSpace(buf)
	if bytes.HasPrefix(trimmed, []byte("<?xml")) || bytes.HasPrefix(trimmed, []byte("<svg")) {
		return "image/svg+xml"
	}
	return "application/octet-stream"
}

// InspectFile conducts comprehensive Magic-Byte, polyglot and cross-extension verification.
//
// The path is attacker-influenced (it arrives in an authenticated JSON request),
// so it is never passed to os.Stat/os.Open directly:
//
//   - it must live below the canonical inspection root (filepath.Clean +
//     filepath.Rel), and a symlink in any component is refused;
//   - the file is opened through secguard.OpenBeneath, which descends the jail one
//     descriptor at a time with openat(2)+O_NOFOLLOW, so a path component
//     replaced between check and open cannot redirect the read (no TOCTOU);
//   - the opened descriptor is what is stat'ed, hashed and scanned, so the
//     inspected bytes are exactly the opened object.
func (a *AirlockInspector) InspectFile(filePath string) (*AirlockInspectionResult, error) {
	policy := a.policySnapshot()
	root, err := a.inspectionRoot(policy)
	if err != nil {
		return nil, err
	}
	relative, err := airlockJailedRelativePath(root, filePath)
	if err != nil {
		return nil, err
	}

	// Lstat classifies the final component before the descriptor walk: a
	// symbolic link is refused explicitly instead of surfacing as a generic
	// resolve error. Enforcement does not depend on this check.
	info, err := os.Lstat(filepath.Join(root, relative))
	if err != nil {
		return nil, NewAirlockValidationException("target file inaccessible", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, NewAirlockBoundaryException("inspection target is a symbolic link; refusing to follow it", nil)
	}
	if !info.Mode().IsRegular() {
		return nil, NewAirlockBoundaryException("inspection target must be a regular file", nil)
	}
	// A symlinked parent directory would make the Lstat above resolve through
	// it while the descriptor walk below refuses it. Classifying it as a jail
	// refusal gives the API a 403 instead of a generic storage error; the
	// refusal itself is enforced by secguard.OpenBeneath, not by this diagnostic.
	if secguard.JailPathIsSymlinked(root, relative) {
		return nil, NewAirlockBoundaryException("inspection target resolves through a symbolic link", nil)
	}

	file, err := secguard.OpenBeneath(root, relative, os.O_RDONLY, 0)
	if err != nil {
		return nil, NewAirlockStorageException("failed to open inspection target", err)
	}
	defer file.Close()

	opened, err := file.Stat()
	if err != nil {
		return nil, NewAirlockStorageException("failed to stat inspection target", err)
	}
	if !opened.Mode().IsRegular() {
		return nil, NewAirlockBoundaryException("inspection target is not a regular file", nil)
	}
	// Pattern 1.5.B: File size measured on the opened object, not on a path.
	fileSize := opened.Size()
	if fileSize <= 0 || fileSize > policy.maxFileSize {
		return nil, NewAirlockValidationException(fmt.Sprintf("file size boundary violation: %d bytes", fileSize), nil)
	}
	if fileSize > airlockScanBudgetBytes {
		// Deterministic rejection instead of a silent partial scan: a "clean"
		// verdict for bytes that were never inspected is the failure mode this
		// budget exists to prevent.
		return nil, NewAirlockValidationException(
			fmt.Sprintf("file exceeds the deterministic content-scan budget of %d bytes; inspection refused without a partial scan", int64(airlockScanBudgetBytes)), nil)
	}

	prefixBuf := make([]byte, airlockInspectHeaderBytes)
	n, readErr := io.ReadFull(file, prefixBuf)
	if readErr != nil && readErr != io.EOF && readErr != io.ErrUnexpectedEOF {
		return nil, NewAirlockStorageException("failed to read file header", readErr)
	}
	prefix := prefixBuf[:n]

	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return nil, NewAirlockStorageException("failed to rewind inspection target", err)
	}
	hasher := sha256.New()
	signals := newAirlockContentSignals()
	if err := scanAirlockReader(io.TeeReader(file, hasher), &signals); err != nil {
		return nil, NewAirlockStorageException("failed to scan inspection target", err)
	}
	digest := hex.EncodeToString(hasher.Sum(nil))

	return a.evaluateInspection(relative, fileSize, digest, DetectMagicType(prefix), prefix, signals)
}

// policySnapshot returns the administrable inspection posture with its safe,
// fail-closed defaults applied.
func (a *AirlockInspector) policySnapshot() airlockPolicy {
	a.mu.RLock()
	defer a.mu.RUnlock()
	policy := a.policy
	if policy.maxFileSize <= 0 {
		policy.maxFileSize = a.maxFileSize
	}
	if policy.quarantineDir == "" {
		policy.quarantineDir = a.quarantineDir
	}
	if policy.mimeMismatchAction == "" {
		policy.mimeMismatchAction = settings.AirlockMimeActionReport
	}
	if policy.executableUploadPolicy == "" {
		policy.executableUploadPolicy = settings.AirlockExecPolicyReject
	}
	if !policy.published {
		// Fail closed. An inspector that has not been configured yet must inspect:
		// returning the zero value here silently disabled magic-byte, polyglot and SVG
		// detection, so every file was reported clean until a policy arrived. A
		// security control defaults to enforcing, never to permitting.
		policy.enabled = true
		policy.polyglotDetection = true
		policy.svgActiveContent = true
	}
	return policy
}

// ApplyPolicy republishes the administrable inspection and staging posture. The
// signature set and the polyglot patterns stay fixed; only their participation
// and the escalation score are administrable.
func (a *AirlockInspector) ApplyPolicy(settings settings.AirlockFabricSettings) error {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.policy = airlockPolicy{
		published:              true,
		enabled:                settings.Enabled,
		quarantineDir:          settings.QuarantineDirectory,
		maxFileSize:            settings.MaxFileSizeBytes,
		mimeMismatchAction:     settings.MimeMismatchAction,
		polyglotDetection:      settings.PolyglotDetection,
		svgActiveContent:       settings.SVGActiveContent,
		executableUploadPolicy: settings.ExecutableUploadPolicy,
		autoQuarantine:         settings.AutoQuarantine,
	}
	return nil
}

// Enabled reports whether upload inspection participates in evaluation.
func (a *AirlockInspector) Enabled() bool {
	if a == nil {
		return false
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.policy.enabled
}

// escalateScore maps a finding to its enforcement score. The administrable
// executable upload policy decides whether a disguised executable is refused
// outright or reported at a score that never crosses a block threshold on its
// own.
func (p airlockPolicy) escalateScore(rejectScore int) int {
	if p.executableUploadPolicy == settings.AirlockExecPolicyReject {
		return rejectScore
	}
	return airlockReportOnlyScore
}

// InspectBytes inspects an in-memory object without staging attacker-controlled content on disk.
func (a *AirlockInspector) InspectBytes(filename string, data []byte) (*AirlockInspectionResult, error) {
	policy := a.policySnapshot()
	if len(data) == 0 || int64(len(data)) > policy.maxFileSize {
		return nil, NewAirlockValidationException(fmt.Sprintf("file size boundary violation: %d bytes", len(data)), nil)
	}
	if int64(len(data)) > airlockScanBudgetBytes {
		return nil, NewAirlockValidationException(
			fmt.Sprintf("object exceeds the deterministic content-scan budget of %d bytes; inspection refused without a partial scan", int64(airlockScanBudgetBytes)), nil)
	}
	digestBytes := sha256.Sum256(data)
	digest := hex.EncodeToString(digestBytes[:])
	prefixEnd := len(data)
	if prefixEnd > airlockInspectHeaderBytes {
		prefixEnd = airlockInspectHeaderBytes
	}
	detectedMime := DetectMagicType(data[:prefixEnd])
	signals := newAirlockContentSignals()
	scanAirlockBytes(data, &signals)
	result, err := a.evaluateInspection(filename, int64(len(data)), digest, detectedMime, data[:prefixEnd], signals)

	// Preservation-on-reject: when the operator asked for automatic quarantine,
	// a refused object is staged so the evidence survives the request.
	if err != nil && result != nil && policy.autoQuarantine && policy.quarantineDir != "" {
		ext := filepath.Ext(filename)
		staged, stageErr := a.StageInJail(digest[:16]+ext, bytes.NewReader(data))
		if stageErr == nil {
			result.QuarantinePath = staged
		} else {
			result.QuarantineError = stageErr.Error()
		}
	}
	return result, err
}

// evaluateInspection is the single, ordered content rule set. It is fed by the
// header prefix and the accumulated streaming scan signals, so the verdict no
// longer depends on one 64 KiB sample.
func (a *AirlockInspector) evaluateInspection(filename string, fileSize int64, digest, detectedMime string, header []byte, signals airlockContentSignals) (*AirlockInspectionResult, error) {
	policy := a.policySnapshot()
	ext := strings.ToLower(filepath.Ext(filename))
	result := &AirlockInspectionResult{
		IsClean: true, DetectedMime: detectedMime, DeclaredExtension: ext, FileSize: fileSize,
		SHA256: digest, RiskScore: 0, Timestamp: time.Now().UTC(),
	}
	if !policy.enabled {
		return result, nil
	}

	if detectedMime == "application/x-executable" && (ext == ".png" || ext == ".jpg" || ext == ".jpeg" || ext == ".pdf" || ext == ".txt") {
		result.IsClean = false
		result.RiskScore = clampScore(policy.escalateScore(250))
		result.ThreatType = "DISGUISED_EXECUTABLE_PAYLOAD"
		return result, NewAirlockSecurityException("ELF executable disguised as user document", nil)
	}
	trimmedHeader := bytes.TrimSpace(header)

	// F-11: env-shebang scripts are executable content regardless of the
	// declared extension. The shebang path was completely invisible before.
	if len(trimmedHeader) >= 2 && trimmedHeader[0] == '#' && trimmedHeader[1] == '!' {
		result.IsClean = false
		result.RiskScore = clampScore(policy.escalateScore(220))
		result.ThreatType = "SCRIPT_SHEBANG_PAYLOAD"
		return result, NewAirlockSecurityException("uploaded object starts with an executable shebang", nil)
	}

	if policy.mimeMismatchAction == settings.AirlockMimeActionReport {
		if expected, known := declaredMediaTypes[ext]; known && detectedMime != expected && detectedMime != "application/octet-stream" {
			result.IsClean = false
			result.RiskScore = clampScore(policy.escalateScore(180))
			result.ThreatType = "MIME_EXTENSION_MISMATCH"
			return result, NewAirlockSecurityException(fmt.Sprintf("file declared %s but magic bytes indicate %s", ext, detectedMime), nil)
		}
		if _, active := activeContentMIME[detectedMime]; active {
			switch ext {
			case ".html", ".htm", ".xhtml", ".shtml", ".svg":
				// The extension matches active content; the active-content rules
				// below decide.
			default:
				result.IsClean = false
				result.RiskScore = clampScore(policy.escalateScore(200))
				result.ThreatType = "MIME_EXTENSION_MISMATCH"
				return result, NewAirlockSecurityException(fmt.Sprintf("file declared %s but magic bytes indicate active content %s", ext, detectedMime), nil)
			}
		}
	}

	isHTMLDocument := ext == ".html" || ext == ".htm" || ext == ".xhtml" || ext == ".shtml" || detectedMime == "text/html"
	if isHTMLDocument && signals.htmlActiveContent {
		result.IsClean = false
		result.RiskScore = clampScore(policy.escalateScore(210))
		result.ThreatType = "HTML_ACTIVE_CONTENT"
		return result, NewAirlockSecurityException("HTML upload contains active scripting or event-handler content", nil)
	}

	// SVG keeps its own, stricter rule set (XXE, SMIL, foreignObject, data:-URI).
	// Only the content rules are SVG-specific; the extension policy below runs
	// for every object.
	isSVGDocument := policy.svgActiveContent && (ext == ".svg" || detectedMime == "image/svg+xml")
	if isSVGDocument {
		if signals.svgXXE {
			result.IsClean = false
			result.RiskScore = clampScore(policy.escalateScore(250))
			result.ThreatType = "SVG_XXE_INJECTION"
			return result, NewAirlockSecurityException("SVG contains forbidden XML external entity (XXE)", nil)
		}
		if signals.svgActiveContent {
			result.IsClean = false
			result.RiskScore = clampScore(policy.escalateScore(200))
			result.ThreatType = "SVG_ACTIVE_CONTENT"
			return result, NewAirlockSecurityException("SVG contains SMIL animation, foreignObject or data:-URI active content", nil)
		}
	}

	// F-11: script-capable extensions are escalated according to the existing
	// executable upload policy (reject => refused, report => visible finding).
	// This check is top-level: it must flag a .php/.js/.jsp upload even when the
	// file body carries no other active-content marker.
	if _, scriptable := scriptCapableExtensions[ext]; scriptable {
		result.IsClean = false
		result.RiskScore = clampScore(policy.escalateScore(160))
		result.ThreatType = "SCRIPT_CAPABLE_UPLOAD"
		if policy.executableUploadPolicy == settings.AirlockExecPolicyReject {
			return result, NewAirlockSecurityException(fmt.Sprintf("script-capable upload extension %s rejected", ext), nil)
		}
		return result, NewAirlockSecurityException(fmt.Sprintf("script-capable upload extension %s flagged", ext), nil)
	}

	if policy.svgActiveContent && !isSVGDocument && signals.svgDataURI {
		result.IsClean = false
		result.RiskScore = clampScore(policy.escalateScore(200))
		result.ThreatType = "SVG_DATA_URI_PAYLOAD"
		return result, NewAirlockSecurityException("non-SVG upload embeds an active SVG/SMIL payload", nil)
	}
	if policy.polyglotDetection && signals.polyglotIndex >= 0 {
		result.IsClean = false
		result.RiskScore = 200
		result.ThreatType = "POLYGLOT_SCRIPT_INJECTION"
		return result, NewAirlockSecurityException("polyglot script payload embedded in binary body", nil)
	}
	return result, nil
}

// openJailDestination creates the staging file for the quarantine vault.
//
// O_CREATE|O_EXCL refuses an existing path and a symbolic link in the same step,
// so a link planted inside the vault cannot redirect the write outside it and a
// race between a check and the open cannot exist. An existing object is never
// truncated either: quarantined content is evidence, so a colliding name receives
// a fresh random suffix instead of destroying what is already stored.
// openJailDestination creates the staging file for the quarantine vault.
//
// The file name comes from an upload, so the whole path is resolved one component
// at a time relative to the vault descriptor. A single Lstat on the directory plus
// O_EXCL on the final name would protect only the last component; a symlinked
// parent directory would still redirect the write while the exclusive create
// succeeded. An existing object is never truncated either: quarantined content is
// evidence, so a colliding name receives a fresh random suffix instead.
func openJailDestination(dir, name string) (string, *os.File, error) {
	for attempt := 0; attempt < 4; attempt++ {
		base := name
		if attempt > 0 {
			suffix, err := secguard.RandomBytesHex(8)
			if err != nil {
				return "", nil, NewAirlockStorageException("failed to allocate a jail name", err)
			}
			base = name + "." + suffix
		}
		file, err := secguard.OpenBeneath(dir, base, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			return filepath.Join(dir, base), file, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return "", nil, NewAirlockStorageException("failed to open jail destination", err)
		}
	}
	return "", nil, NewAirlockStorageException("quarantine vault could not allocate a free name", nil)
}

// StageInJail stages an incoming download in the quarantine vault under 0600 permissions (Pattern 1.5.E compliance).
func (a *AirlockInspector) StageInJail(filename string, r io.Reader) (string, error) {
	policy := a.policySnapshot()
	quarantineDir := policy.quarantineDir
	if quarantineDir == "" {
		return "", NewAirlockStorageException("quarantine directory unconfigured", nil)
	}

	cleanName := filepath.Base(filepath.Clean(filename))
	if cleanName == "." || cleanName == "/" || cleanName == "\\" || cleanName == "" {
		return "", NewAirlockValidationException("invalid staged filename", nil)
	}

	if err := os.MkdirAll(quarantineDir, 0o700); err != nil {
		return "", NewAirlockStorageException("failed to prepare quarantine directory", err)
	}
	// S12 hard quota enforcement: ensure the quarantine vault keeps at least
	// QuarantineReserveBytes (256 MiB) free before staging a new file.
	if free, statErr := FilesystemFreeBytes(quarantineDir); statErr == nil && free < QuarantineReserveBytes {
		return "", NewAirlockStorageException("quarantine filesystem reserve below 256 MiB minimum", nil)
	}
	// Resolving the configured root once gives a stable anchor for the walk and
	// makes the write and the cleanup agree on the same directory. The escape
	// protection is not this call: secguard.OpenBeneath refuses a symbolic link in every
	// component below the anchor, including the ones a caller could influence.
	resolvedDir, err := filepath.EvalSymlinks(quarantineDir)
	if err != nil {
		resolvedDir = filepath.Clean(quarantineDir)
	}

	destination, out, err := openJailDestination(resolvedDir, cleanName)
	if err != nil {
		return "", err
	}
	defer out.Close()

	// Enforce hard size boundary pre-flight during streaming copy (Pattern 1.5.B)
	limitReader := io.LimitReader(r, policy.maxFileSize+1)
	written, err := io.Copy(out, limitReader)
	if err != nil {
		_ = out.Close()
		_ = secguard.RemoveBeneath(resolvedDir, filepath.Base(destination))
		return "", NewAirlockStorageException("failed to write payload into jail", err)
	}
	if written > policy.maxFileSize {
		_ = out.Close()
		_ = secguard.RemoveBeneath(resolvedDir, filepath.Base(destination))
		return "", NewAirlockValidationException(fmt.Sprintf("file size boundary violation: exceeds limit of %d bytes", policy.maxFileSize), nil)
	}

	return destination, nil
}
