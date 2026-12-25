package sensors

import (
	"bytes"
	"testing"
)

// GF-007 regression: benign opaque-body tokens (online=true, only=2, ...) must
// not be classified as active HTML content. Event-handler attributes remain
// active only when they are real attribute names inside an HTML start tag.
func TestAirlock_HTMLActiveContentRequiresRealTagContext(t *testing.T) {
	t.Parallel()
	benign := []string{
		"online=true",
		"only=2",
		"onion=1",
		"one=1",
		"on=true",
		"plain text with online=true and only=2",
		"<p>online=true</p>",
		`<a title="online=true" href="/x">x</a>`,
		`<div data-note="only=2">text</div>`,
		"2 < 3 and online=true",
		"<!-- onload=alert(1) is only a comment -->",
	}
	for _, body := range benign {
		signals := newAirlockContentSignals()
		signals.consume([]byte(body))
		if signals.htmlActiveContent {
			t.Errorf("benign opaque body %q was classified as HTML active content", body)
		}
	}
}

func TestAirlock_HTMLActiveContentStillDetectsEventHandlerAttributes(t *testing.T) {
	t.Parallel()
	cases := []string{
		`<html><body><img src=x onerror=alert(1)></body></html>`,
		`<html><body onload="alert(1)"></body></html>`,
		`<div ONCLICK=alert(1)>click</div>`,
		`<a href="/x" onmouseover="alert(1)">hover</a>`,
		`<img src=x /onerror=alert(1)>`,
		`<svg/onload=alert(1)>`,
		`<video><source onerror="alert(1)"></video>`,
	}
	for _, body := range cases {
		signals := newAirlockContentSignals()
		signals.consume([]byte(body))
		if !signals.htmlActiveContent {
			t.Errorf("real HTML event-handler payload %q was not detected", body)
		}
	}
}

func TestAirlock_HTMLActiveEventScanSurvivesChunkBoundaries(t *testing.T) {
	t.Parallel()
	// Handler attribute starts after the first 64 KiB chunk. A stateless regexp
	// over overlapping windows could miss it; the state machine must not.
	body := []byte("<div ")
	body = append(body, bytes.Repeat([]byte("a"), airlockScanChunkBytes+1024)...)
	body = append(body, []byte(` onmouseover="alert(1)">`)...)

	bytesSignals := newAirlockContentSignals()
	scanAirlockBytes(body, &bytesSignals)
	if !bytesSignals.htmlActiveContent {
		t.Fatal("event handler after a scan-chunk boundary was not detected by scanAirlockBytes")
	}

	readerSignals := newAirlockContentSignals()
	if err := scanAirlockReader(bytes.NewReader(body), &readerSignals); err != nil {
		t.Fatalf("scanAirlockReader: %v", err)
	}
	if !readerSignals.htmlActiveContent {
		t.Fatal("event handler after a scan-chunk boundary was not detected by scanAirlockReader")
	}

	// Control: the same padded bytes without a tag/handler stay clean.
	clean := []byte("<div ")
	clean = append(clean, bytes.Repeat([]byte("a"), airlockScanChunkBytes+1024)...)
	clean = append(clean, []byte(`>online=true and only=2`)...)
	cleanSignals := newAirlockContentSignals()
	scanAirlockBytes(clean, &cleanSignals)
	if cleanSignals.htmlActiveContent {
		t.Fatal("benign padded tag text was classified as HTML active content")
	}
}

func TestAirlock_RequestOpaqueBodyFalsePositiveRegression(t *testing.T) {
	t.Parallel()
	inspector, err := NewAirlockInspector(t.TempDir(), 2<<20)
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{"online=true", "only=2", "onion=1"} {
		result, err := inspector.InspectRequestBody("text/plain", []byte(body))
		if err != nil || result == nil || !result.IsClean {
			t.Fatalf("benign opaque body %q rejected after GF-007 fix: result=%+v err=%v", body, result, err)
		}
	}
	for _, body := range []string{`<img src=x onerror=alert(1)>`, `<body onload="alert(1)">`} {
		result, err := inspector.InspectRequestBody("text/plain", []byte(body))
		if err == nil || result == nil || result.ThreatType != "HTML_ACTIVE_CONTENT" {
			t.Fatalf("HTML event handler %q no longer rejected: result=%+v err=%v", body, result, err)
		}
	}
}
