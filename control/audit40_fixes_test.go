// STATUS: V6.4.1 AUDIT-FIXES
package main

// VGT-AUDIT-20261206-6410 regression tests for the Agent-3 findings that are
// pure, table-testable in the control package.

import (
	"bytes"
	"net/http"
	"strings"
	"testing"
)

func TestThreatTokenRejectsSupernetAndReservedBypasses(t *testing.T) {
	// The eight /1-style supernets (and their IPv6 siblings) that covered
	// private/reserved space while their base address looked public.
	for _, token := range []string{
		"128.0.0.0/1", "64.0.0.0/2", "32.0.0.0/3", "16.0.0.0/4", "8.0.0.0/5",
		"4.0.0.0/6", "2.0.0.0/7", "1.0.0.0/8", "8000::/1", "4000::/2",
		"10.0.0.0/8", "192.168.0.0/16", "169.254.169.254/32", "100.64.0.0/10",
		"127.0.0.0/8", "224.0.0.0/4", "fe80::/10", "fc00::/7",
		"::ffff:10.0.0.0/104",
	} {
		if _, ok := parseThreatToken(token); ok {
			t.Errorf("poisoning bypass %q was accepted as a threat indicator", token)
		}
	}
	for _, token := range []string{
		"1.2.3.0/24", "8.8.8.8", "203.0.114.0/24", "2001:4860::/32", "2606:4700::/32",
	} {
		if _, ok := parseThreatToken(token); !ok {
			t.Errorf("legitimate indicator %q was rejected", token)
		}
	}
}

func TestCriticalManagementActionRejectsPathDesync(t *testing.T) {
	valid := []struct {
		method string
		path   string
	}{
		{http.MethodDelete, "/api/v1/xdr/permits/abc123"},
		{http.MethodDelete, "/api/v1/xdr/review/deadbeef"},
		{http.MethodPost, "/api/v1/xdr/review/deadbeef/ack"},
		{http.MethodPost, "/api/v1/quarantine/prune"},
		{http.MethodPost, "/api/v1/xdr/permits"},
		{http.MethodPost, "/api/v1/chameleon/reveal"},
		{http.MethodPost, "/api/v1/xdr/update-window/override"},
	}
	for _, testCase := range valid {
		if _, ok := criticalManagementAction(testCase.method, testCase.path); !ok {
			t.Errorf("critical route %s %s was not classified critical", testCase.method, testCase.path)
		}
	}
	invalid := []struct {
		method string
		path   string
	}{
		{http.MethodDelete, "/api/v1/xdr/permits/..%2F..%2Fsomething"},
		{http.MethodDelete, "/api/v1/xdr/permits/%2e%2e"},
		{http.MethodDelete, "/api/v1/xdr/permits/../prune"},
		{http.MethodDelete, "/api/v1/xdr/permits/a/b"},
		{http.MethodDelete, "/api/v1/xdr/review/a%2Fb"},
		{http.MethodPost, "/api/v1/xdr/review/a%2Fb/ack"},
		{http.MethodPost, "/api/v1/quarantine//prune"},
		{http.MethodDelete, "/api/v1/xdr/permits/%00"},
	}
	for _, testCase := range invalid {
		if action, ok := criticalManagementAction(testCase.method, testCase.path); ok {
			t.Errorf("desync path %s %s was classified as %q", testCase.method, testCase.path, action)
		}
	}
}

func TestPermitProfilesExcludeHomeAndRootOnlyRoots(t *testing.T) {
	for _, profile := range builtinPermitProfiles() {
		for _, prefix := range profile.Scope.PathPrefixes {
			if prefix == "/home" || strings.HasPrefix(prefix, "/home/") {
				t.Errorf("profile %s grants the writable home tree (%s)", profile.PermitID, prefix)
			}
		}
	}
}

func TestMaintenanceScriptAllowlistIsNarrow(t *testing.T) {
	for _, allowed := range []string{
		"/usr/lib/apt/methods/http", "/usr/lib/dpkg/info/pkg.postinst",
		"/usr/share/unattended-upgrades/unattended-upgrade", "/usr/bin/apt-get", "/usr/bin/dpkg",
	} {
		if !maintenanceScriptPathAllowed(allowed) {
			t.Errorf("packaged maintenance script %q is not allowlisted", allowed)
		}
	}
	for _, denied := range []string{
		"/usr/bin/python3", "/usr/bin/sh", "/usr/bin/bash", "/usr/lib/os-release",
		"/tmp/script.sh", "/usr/lib/apt/../../bin/sh", "/usr/lib/evil",
	} {
		if maintenanceScriptPathAllowed(denied) {
			t.Errorf("untrusted script %q is allowlisted", denied)
		}
	}
}

func TestL7FastPassUnicodeAndMiddleMarkers(t *testing.T) {
	// U+0130 changes its byte length under strings.ToLower; the old code sliced the
	// original body with lowercased indices (remote panic).
	unicodeBody := append(bytes.Repeat([]byte("a"), 65_536), []byte("\u0130<title>")...)
	// The regression is a panic/out-of-range slice; a valid call that returns is
	// the assertion (the marker itself is not necessarily a rule match).
	_ = l7RawBodyFindings(unicodeBody)
	// A direct marker in the middle of a large body must still be found.
	middle := append(bytes.Repeat([]byte("b"), 70_000), []byte("<script>alert(1)</script>")...)
	middle = append(middle, bytes.Repeat([]byte("c"), 70_000)...)
	if findings := l7RawBodyFindings(middle); len(findings) == 0 {
		t.Fatal("marker in the middle of a large body was not detected")
	}
	if first, _ := l7SharedFastPassDetector(); first == nil {
		t.Fatal("shared fast-pass detector failed to initialize")
	} else if second, _ := l7SharedFastPassDetector(); first != second {
		t.Fatal("fast-pass detector is recompiled per request")
	}
}
