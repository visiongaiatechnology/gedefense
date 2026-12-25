// STATUS: DIAMANT VGT SUPREME
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"time"
)

func (e *XDREngine) recordSyslogGuardHit(hit syslogGuardHit, now time.Time) {
	if e == nil || e.state == nil || hit.Lines < 0 {
		return
	}
	summary := fmt.Sprintf(
		"Syslog saturation/skew observed: tag=%s lines_in_window=%d skewed_timestamps=%d window=%s",
		hit.Tag, hit.Lines, hit.Skew, syslogGuardWindow,
	)
	outcome := "observed a syslog line-rate/skew anomaly; logging remains available and no logger was modified"
	node := AttackStoryNode{
		NodeID:     fmt.Sprintf("syslog-guard-%d", now.UnixNano()),
		Timestamp:  now,
		Sensor:     "syslog-guard",
		Category:   "sensor-health",
		EventType:  "LOG_SATURATION_SKEW",
		EntityID:   "syslog:" + hit.Tag,
		Actor:      "local-logger",
		Severity:   "high",
		Confidence: 85,
		EventUUID:  randomID(),
		Metadata: map[string]string{
			"tag":       hit.Tag,
			"lines":     fmt.Sprintf("%d", hit.Lines),
			"skewed":    fmt.Sprintf("%d", hit.Skew),
			"window":    syslogGuardWindow.String(),
			"tolerance": syslogGuardSkewTolerance.String(),
		},
	}
	node.Digest = node.ComputeNodeDigest()
	_ = e.state.RecordEvidence(EvidenceRecord{
		Severity: "high", Kind: syslogGuardEventKind, Source: "syslog-guard",
		Message: summary, Target: "syslog:" + hit.Tag, Time: now,
	})
	e.appendIncident(XDRIncident{
		ID: randomID(), Time: now, Severity: "high", Score: 110,
		RuleIDs: []string{syslogGuardRuleID}, Categories: []string{"sensor-health", "log-integrity"},
		Summary: summary, Decision: "alert", Action: "none", Outcome: outcome,
		ExecutionChainID: node.NodeID, AttackStory: []AttackStoryNode{node}, EvidenceRoot: node.Digest,
	})
	e.state.AddEvent(Event{
		Time: now, Severity: "high", Kind: syslogGuardEventKind, Source: "syslog-guard",
		Message: summary + "; " + outcome, Target: "syslog:" + tagTarget(hit.Tag),
	})
}

func tagTarget(tag string) string {
	if tag == "" {
		return "unknown"
	}
	return tag
}

// openSyslogReadOnly opens the configured syslog path without following a
// symlink. A missing path is a normal startup state (journald-only hosts); no
// replacement command or shell fallback is attempted.
func openSyslogReadOnly(path string) (*os.File, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), path)
	if file == nil {
		_ = syscall.Close(fd)
		return nil, errors.New("syslog descriptor is invalid")
	}
	return file, nil
}

func syslogFileSize(file *os.File) (int64, error) {
	info, err := file.Stat()
	if err != nil {
		return 0, err
	}
	if !info.Mode().IsRegular() {
		return 0, errors.New("syslog path is not a regular file")
	}
	return info.Size(), nil
}

// runSyslogGuard tails one syslog file until ctx is cancelled.
func (e *XDREngine) runSyslogGuard(ctx context.Context, path string) {
	if e == nil || path == "" {
		return
	}
	detector := newSyslogGuardDetector()
	ticker := time.NewTicker(syslogGuardPollInterval)
	defer ticker.Stop()

	var offset int64 = -1
	initialized := false
	var partial []byte

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			file, err := openSyslogReadOnly(path)
			if err != nil {
				continue
			}
			size, err := syslogFileSize(file)
			if err != nil {
				_ = file.Close()
				continue
			}
			if !initialized {
				// First observation: start at the current end so pre-existing
				// history is not misread as a burst.
				offset = size
				initialized = true
				partial = nil
				_ = file.Close()
				continue
			}
			if size < offset {
				// A rotation/truncation restarts at the beginning.
				offset = 0
				partial = nil
			}
			if size == offset {
				_ = file.Close()
				continue
			}
			if _, err := file.Seek(offset, io.SeekStart); err != nil {
				_ = file.Close()
				continue
			}
			limit := int64(syslogGuardReadLimit)
			if size-offset < limit {
				limit = size - offset
			}
			buffer := make([]byte, limit)
			read, readErr := io.ReadFull(file, buffer)
			if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
				_ = file.Close()
				continue
			}
			_ = file.Close()
			offset += int64(read)
			data := append(partial, buffer[:read]...)
			for {
				index := bytes.IndexByte(data, '\n')
				if index < 0 {
					break
				}
				line := strings.TrimRight(string(data[:index]), "\r")
				data = data[index+1:]
				if len(line) > syslogGuardMaxLine {
					line = line[:syslogGuardMaxLine]
				}
				if hit := detector.Observe(line, now.UTC()); hit != nil {
					e.recordSyslogGuardHit(*hit, now.UTC())
				}
			}
			if len(data) > syslogGuardMaxLine {
				data = data[len(data)-syslogGuardMaxLine:]
			}
			partial = append(partial[:0], data...)
		}
	}
}
