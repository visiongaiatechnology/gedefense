// STATUS: DIAMANT VGT SUPREME
package main

// S20 syslog saturation and timestamp-skew watcher.
//
// The watcher is a read-only, bounded append tail of the host syslog file. It
// never writes a log line, never invokes a shell and never follows a symlink:
// it opens the configured path with O_NOFOLLOW, tracks a byte offset and reads
// at most 4 MiB per poll. A burst is counted per syslog tag inside a five-second
// window; a timestamp skew is measured between the sender-provided `ts=` field
// and the control-plane clock (the probe never changes the host clock).
//
// Detection is observe-only: one deduplicated XDR incident and event per burst
// or skew window, with a five-minute cooldown. It does not terminate a logger,
// change a unit or touch the sender. A missing/unreadable syslog file is simply
// no telemetry; it is not reported as a clean result.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"syscall"
	"time"
)

const (
	defaultSyslogPath = "/var/log/syslog"

	syslogGuardPollInterval  = 250 * time.Millisecond
	syslogGuardWindow        = 5 * time.Second
	syslogGuardBurstLimit    = 250
	syslogGuardSkewLimit     = 10
	syslogGuardSkewTolerance = 10 * time.Second
	syslogGuardCooldown      = 5 * time.Minute
	syslogGuardReadLimit     = 4 << 20
	syslogGuardMaxLine       = 8 << 10
	syslogGuardMaxTags       = 64
	syslogGuardRetry         = 5 * time.Second

	syslogGuardRuleID    = "XDR.S20.LOG_SATURATION"
	syslogGuardEventKind = "xdr.log_saturation_skew"
)

var (
	// Accept both RFC3164 ("Dec 18 13:27:13 host tag[pid]: msg") and
	// RFC5424/rsyslog ISO-8601 ("2026-12-18T13:27:13.123456+00:00 host tag[pid]: msg")
	// formats emitted by rsyslog/syslog-ng on Ubuntu 24.04 and other Linux distros.
	syslogGuardLineRE = regexp.MustCompile(`^(?:[A-Z][a-z]{2}\s+[ 0-9]\d\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+\S+\s+([^\s:\[]+)(?:\[\d+\])?:\s?(.*)$`)
	syslogGuardTSRE   = regexp.MustCompile(`(?:^|\s)ts=(\S+)`)
)

type syslogGuardHit struct {
	Tag   string
	Lines int
	Skew  int
}

type syslogGuardBucket struct {
	start time.Time
	lines int
	skew  int
}

// syslogGuardDetector is the pure window state machine. It is safe for one
// poller goroutine and directly testable without a filesystem.
type syslogGuardDetector struct {
	windowStart time.Time
	lastFire    time.Time
	buckets     map[string]*syslogGuardBucket
}

func newSyslogGuardDetector() *syslogGuardDetector {
	return &syslogGuardDetector{buckets: make(map[string]*syslogGuardBucket)}
}

func syslogLineTagAndMessage(line string) (string, string) {
	match := syslogGuardLineRE.FindStringSubmatch(line)
	if len(match) != 3 {
		return "", ""
	}
	tag := strings.TrimSpace(match[1])
	if len(tag) > 32 {
		tag = tag[:32]
	}
	return tag, match[2]
}

// syslogLineSkew extracts the sender timestamp from the payload and compares
// it with the control-plane wall clock. A missing or malformed ts= is not a
// skew event; it is simply an ordinary log line.
func syslogLineSkew(message string, now time.Time) (time.Duration, bool) {
	match := syslogGuardTSRE.FindStringSubmatch(message)
	if len(match) != 2 {
		return 0, false
	}
	stamp, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(match[1]))
	if err != nil {
		stamp, err = time.Parse(time.RFC3339, strings.TrimSpace(match[1]))
	}
	if err != nil {
		return 0, false
	}
	skew := now.Sub(stamp)
	if skew < 0 {
		skew = -skew
	}
	return skew, true
}

// observe consumes one complete syslog line. It returns a hit once per burst
// or skew window and resets all counters after firing.
func (d *syslogGuardDetector) observe(line string, now time.Time) *syslogGuardHit {
	if d == nil || now.IsZero() {
		return nil
	}
	tag, message := syslogLineTagAndMessage(line)
	if tag == "" {
		return nil
	}
	if d.windowStart.IsZero() || now.Sub(d.windowStart) > syslogGuardWindow {
		d.windowStart = now
		clear(d.buckets)
	}
	if len(d.buckets) >= syslogGuardMaxTags {
		if _, exists := d.buckets[tag]; !exists {
			return nil
		}
	}
	bucket := d.buckets[tag]
	if bucket == nil {
		bucket = &syslogGuardBucket{start: now}
		d.buckets[tag] = bucket
	}
	if now.Sub(bucket.start) > syslogGuardWindow {
		bucket.start = now
		bucket.lines = 0
		bucket.skew = 0
	}
	bucket.lines++
	if skew, ok := syslogLineSkew(message, now); ok && skew > syslogGuardSkewTolerance {
		bucket.skew++
	}
	if bucket.lines < syslogGuardBurstLimit && bucket.skew < syslogGuardSkewLimit {
		return nil
	}
	if !d.lastFire.IsZero() && now.Sub(d.lastFire) < syslogGuardCooldown {
		return nil
	}
	d.lastFire = now
	hit := &syslogGuardHit{Tag: tag, Lines: bucket.lines, Skew: bucket.skew}
	clear(d.buckets)
	d.windowStart = now
	return hit
}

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
				if hit := detector.observe(line, now.UTC()); hit != nil {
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
