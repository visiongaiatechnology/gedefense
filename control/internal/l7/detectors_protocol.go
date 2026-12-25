// STATUS: DIAMANT VGT SUPREME
package l7

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"mime"
	"mime/multipart"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

type l7ProtocolDetector struct{}

func (l7ProtocolDetector) Detect(ctx context.Context, req NormalizedRequest, _ *l7RuntimeSnapshot) ([]L7Finding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	findings := make([]L7Finding, 0, 5)
	contentLengths := req.Headers["content-length"]
	if len(contentLengths) > 1 {
		findings = append(findings, newL7Finding("L7.HTTP.DUPLICATE_CONTENT_LENGTH", "protocol-anomaly", "critical", 120, 98, "header.content-length", strings.Join(contentLengths, ","), "Multiple Content-Length headers were supplied"))
	}
	for _, value := range contentLengths {
		parsed, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
		if err != nil || parsed < 0 {
			findings = append(findings, newL7Finding("L7.HTTP.INVALID_CONTENT_LENGTH", "protocol-anomaly", "critical", 120, 99, "header.content-length", value, "Invalid Content-Length framing was supplied"))
			break
		}
	}
	transferEncodings := req.Headers["transfer-encoding"]
	if len(contentLengths) > 0 && len(transferEncodings) > 0 {
		findings = append(findings, newL7Finding("L7.HTTP.CL_TE_AMBIGUITY", "protocol-anomaly", "critical", 125, 99, "headers", "content-length|transfer-encoding", "Content-Length and Transfer-Encoding are simultaneously present"))
	}
	for _, value := range transferEncodings {
		parts := strings.Split(strings.ToLower(value), ",")
		if len(parts) == 0 || strings.TrimSpace(parts[len(parts)-1]) != "chunked" {
			findings = append(findings, newL7Finding("L7.HTTP.INVALID_TRANSFER_ENCODING", "protocol-anomaly", "high", 90, 95, "header.transfer-encoding", value, "Transfer-Encoding framing did not terminate in chunked"))
			break
		}
	}
	if req.Method == "TRACE" {
		findings = append(findings, newL7Finding("L7.HTTP.TRACE_METHOD", "protocol-anomaly", "medium", 50, 98, "method", req.Method, "HTTP TRACE request observed"))
	}
	return findings, nil
}

// l7EncodingDepthDetector emits an explicit finding when a value had to be
// decoded more than once. The fixpoint expansion makes the payload visible to
// the signature detectors; this detector additionally records the composed
// encoding itself as a detection signal, so an attacker cannot hide a
// signature-unknown payload behind layered encoding (F-10 / CHAIN-008).
type l7EncodingDepthDetector struct{}

func (l7EncodingDepthDetector) Detect(ctx context.Context, req NormalizedRequest, _ *l7RuntimeSnapshot) ([]L7Finding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	deepest := 0
	location := ""
	evidence := ""
	for _, candidate := range req.Candidates {
		if candidate.Depth > deepest {
			deepest = candidate.Depth
			location = candidate.Location
			evidence = candidate.Value
		}
	}
	if deepest < 2 {
		return nil, nil
	}
	return []L7Finding{newL7Finding(
		"L7.ENCODING.MULTI_LAYER", "encoding-evasion", "high", 60, 85, location, evidence,
		"Request value used layered encoding; every decoded layer was inspected and the composed encoding is a detection signal",
	)}, nil
}

type l7UploadDetector struct {
	live            *l7Runtime
	airlock         AirlockInspector
	isScriptableExt func(string) bool
}

func (d l7UploadDetector) Detect(ctx context.Context, req NormalizedRequest, snapshot *l7RuntimeSnapshot) ([]L7Finding, error) {
	if req.ContentType != "multipart/form-data" || len(req.Body) == 0 {
		return nil, nil
	}
	values := req.Headers["content-type"]
	if len(values) == 0 {
		return nil, nil
	}
	_, params, err := mime.ParseMediaType(values[0])
	if err != nil || params["boundary"] == "" || len(params["boundary"]) > 200 {
		return []L7Finding{newL7Finding("L7.UPLOAD.INVALID_MULTIPART", "file-upload", "high", 80, 92, "body.multipart", req.BodySHA256, "Malformed multipart upload framing detected")}, nil
	}
	cfg := snapshot.cfg
	reader := multipart.NewReader(bytes.NewReader(req.Body), params["boundary"])
	findings := make([]L7Finding, 0, 2)
	parts := 0
	progressSeen := false
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		part, nextErr := reader.NextPart()
		if nextErr == io.EOF {
			break
		}
		if nextErr != nil {
			findings = append(findings, newL7Finding("L7.UPLOAD.INVALID_MULTIPART", "file-upload", "high", 80, 96, "body.multipart", req.BodySHA256, "Malformed multipart upload framing detected"))
			break
		}
		parts++
		if parts > cfg.MaxMultipartParts {
			findings = append(findings, newL7Finding("L7.UPLOAD.PART_BUDGET", "file-upload", "high", 75, 99, "body.multipart", req.BodySHA256, "Multipart part budget exceeded"))
			break
		}
		// PHP processes the session upload-progress handler before any application script runs,
		// which is exactly the path a WAF loaded through auto_prepend_file cannot protect. The
		// field name is the observable trigger of that handler family; it is flagged once per
		// request and is administrable like every other built-in L7 rule.
		if !progressSeen && phpUploadProgressField(part.FormName()) {
			progressSeen = true
			findings = append(findings, newL7Finding(
				"L7.PHP.SESSION_UPLOAD_PROGRESS", "php-upload-progress", "critical", 110, 96,
				"body.multipart.field", req.BodySHA256,
				"PHP session upload-progress field detected; PHP handles this request before application code, the suspected exploit surface of the disclosed PHP vulnerability",
			))
		}
		filename := part.FileName()
		if filename == "" {
			_ = part.Close()
			continue
		}
		data, readErr := io.ReadAll(io.LimitReader(part, int64(cfg.MaxUploadBytes)+1))
		_ = part.Close()
		if readErr != nil {
			continue
		}
		if len(data) > cfg.MaxUploadBytes {
			// FIND-016(a): fail closed (>= default BlockScore 90) and still enforce
			// extension/Airlock checks on the bounded prefix so oversized script
			// uploads (.php, .jsp, etc.) cannot bypass Airlock.
			findings = append(findings, newL7Finding("L7.UPLOAD.SIZE_BUDGET", "file-upload", "high", 95, 99, "upload."+safeLocationKey(filename), req.BodySHA256, "Uploaded file exceeds the inline inspection budget"))
			if d.airlock != nil && cfg.MaxUploadBytes > 0 {
				if result, inspectErr := d.airlock.InspectBytes(filename, data[:cfg.MaxUploadBytes]); inspectErr != nil && result != nil {
					findings = append(findings, newL7Finding("L7.UPLOAD."+result.ThreatType, "file-upload", "critical", ClampScore(result.RiskScore), 96, "upload."+safeLocationKey(filename), result.SHA256, "Airlock rejected an oversized uploaded object"))
				}
			} else {
				ext := strings.ToLower(filepath.Ext(filename))
				if d.isScriptableExt != nil && d.isScriptableExt(ext) {
					findings = append(findings, newL7Finding("L7.UPLOAD.SCRIPT_CAPABLE_UPLOAD", "file-upload", "critical", 160, 96, "upload."+safeLocationKey(filename), req.BodySHA256, "Oversized upload carries a script-capable extension"))
				}
			}
			continue
		}
		if d.airlock == nil {
			continue
		}
		result, inspectErr := d.airlock.InspectBytes(filename, data)
		if inspectErr != nil && result != nil {
			findings = append(findings, newL7Finding("L7.UPLOAD."+result.ThreatType, "file-upload", "critical", ClampScore(result.RiskScore), 96, "upload."+safeLocationKey(filename), result.SHA256, "Airlock rejected an uploaded object"))
		}
		if len(findings) >= 8 {
			break
		}
	}
	return findings, nil
}

// phpUploadProgressField matches the default session.upload_progress.name multipart field name.
// The directive is configurable, but the default form is what an attacker can target on a host
// that never changed it; array forms (name[]) keep the prefix and are matched as well.
func phpUploadProgressField(name string) bool {
	normalized := strings.ToUpper(strings.TrimSpace(name))
	return normalized == "PHP_SESSION_UPLOAD_PROGRESS" || strings.HasPrefix(normalized, "PHP_SESSION_UPLOAD_PROGRESS")
}

func newL7Finding(id, category, severity string, score, confidence int, location, evidence, summary string) L7Finding {
	digest := sha256.Sum256([]byte(evidence))
	return L7Finding{
		RuleID: id, Category: category, Severity: severity, Score: ClampScore(score), Confidence: clampPercent(confidence),
		Location: location, EvidenceSHA256: hex.EncodeToString(digest[:]), Summary: summary,
	}
}

func ClampScore(score int) int {
	if score < 0 {
		return 0
	}
	if score > 250 {
		return 250
	}
	return score
}

func clampPercent(value int) int {
	if value < 0 {
		return 0
	}
	if value > 100 {
		return 100
	}
	return value
}

func AggregateFindings(findings []L7Finding) (int, int, []L7Finding) {
	if len(findings) == 0 {
		return 0, 0, []L7Finding{}
	}
	byRule := make(map[string]L7Finding, len(findings))
	for _, finding := range findings {
		if existing, ok := byRule[finding.RuleID]; !ok || finding.Score > existing.Score {
			byRule[finding.RuleID] = finding
		}
	}
	unique := make([]L7Finding, 0, len(byRule))
	categoryMax := make(map[string]int)
	confidence := 0
	for _, finding := range byRule {
		unique = append(unique, finding)
		if finding.Score > categoryMax[finding.Category] {
			categoryMax[finding.Category] = finding.Score
		}
		if finding.Confidence > confidence {
			confidence = finding.Confidence
		}
	}
	sort.Slice(unique, func(i, j int) bool {
		if unique[i].Score == unique[j].Score {
			return unique[i].RuleID < unique[j].RuleID
		}
		return unique[i].Score > unique[j].Score
	})
	categoryScores := make([]int, 0, len(categoryMax))
	for _, score := range categoryMax {
		categoryScores = append(categoryScores, score)
	}
	sort.Sort(sort.Reverse(sort.IntSlice(categoryScores)))
	score := 0
	weights := []int{1, 2, 4, 8}
	for i, value := range categoryScores {
		if i >= len(weights) {
			break
		}
		score += value / weights[i]
	}
	return ClampScore(score), confidence, unique
}
