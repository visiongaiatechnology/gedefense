package main

import (
	"encoding/json"
	"io"
	"strings"
	"sync"
	"time"
)

const (
	auditSchema = "vgt.gedefense.updater.audit.v1"
	// maxAuditDetailLen bounds free-text audit details so operator input can
	// never inflate the journal line.
	maxAuditDetailLen = 512
)

// auditLogger writes structured JSON audit lines. It never writes secrets: the
// caller only passes versions, hashes, paths and non-secret reasons.
type auditLogger struct {
	mu     sync.Mutex
	writer io.Writer
	now    func() time.Time
}

func newAuditLogger(writer io.Writer, now func() time.Time) *auditLogger {
	if writer == nil {
		writer = io.Discard
	}
	if now == nil {
		now = time.Now
	}
	return &auditLogger{writer: writer, now: now}
}

// Event writes one audit line with the documented schema and action.
func (logger *auditLogger) Event(action string, fields map[string]any) {
	if logger == nil {
		return
	}
	entry := map[string]any{
		"schema": auditSchema,
		"time":   logger.now().UTC().Format(time.RFC3339),
		"action": action,
	}
	for key, value := range fields {
		if key == "schema" || key == "time" || key == "action" {
			continue
		}
		entry[key] = sanitizeAuditValue(value)
	}
	encoded, err := json.Marshal(entry)
	if err != nil {
		return
	}
	logger.mu.Lock()
	defer logger.mu.Unlock()
	_, _ = logger.writer.Write(append(encoded, '\n'))
}

// sanitizeAuditValue strips control characters and bounds free text.
func sanitizeAuditValue(value any) any {
	text, ok := value.(string)
	if !ok {
		return value
	}
	if len(text) > maxAuditDetailLen {
		text = text[:maxAuditDetailLen]
	}
	return strings.Map(func(character rune) rune {
		if character < 0x20 || character == 0x7f {
			return ' '
		}
		return character
	}, text)
}
