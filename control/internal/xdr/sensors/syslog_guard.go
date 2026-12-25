// STATUS: DIAMANT VGT SUPREME
package sensors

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
	"regexp"
	"strings"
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
