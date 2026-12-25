// STATUS: DIAMANT VGT SUPREME
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"regexp"
	"regexp/syntax"
	"strings"
	"testing"
	"time"
)

// TestL7LargeTextBodyDetectsEncodedAndSSTIAtOffset81920 pins FIND-004:
// payloads placed beyond the historical 64 KiB chunkBudget (e.g. offset 81,920
// in a 200 KB text/plain body) must be inspected and blocked, including
// URL-encoded XSS, SSTI, and PHP deserialization payloads.
func TestL7LargeTextBodyDetectsEncodedAndSSTIAtOffset81920(t *testing.T) {
	engine := l7WAF643Engine(t)

	cases := []struct {
		name        string
		contentType string
		offset      int
		payload     []byte
		wantRule    string
	}{
		{
			name:        "url_encoded_xss_offset_81920",
			contentType: "text/plain",
			offset:      81920,
			payload:     []byte("%3Cscript%3Ealert(1)%3C/script%3E"),
			wantRule:    "L7.XSS.SCRIPT_TAG",
		},
		{
			name:        "ssti_arithmetic_offset_81920",
			contentType: "text/plain",
			offset:      81920,
			payload:     []byte("{{1337*1338}}"),
			wantRule:    "L7.SSTI.GADGET",
		},
		{
			name:        "ssti_freemarker_offset_140000",
			contentType: "text/plain",
			offset:      140000,
			payload:     []byte(`<#assign ex = "freemarker.template.utility.Execute"?new()>${ ex("id")}`),
			wantRule:    "L7.SSTI.GADGET",
		},
		{
			name:        "php_deserialize_offset_81920",
			contentType: "text/plain",
			offset:      81920,
			payload:     []byte(`O:8:"stdClass":1:{s:4:"test";s:4:"test";}`),
			wantRule:    "L7.DESERIALIZE.PHP",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := bytes.Repeat([]byte("A "), 100_000)
			copy(body[tc.offset:], tc.payload)

			req := l7Request("/submit")
			req.Method = http.MethodPost
			req.Headers = []L7Header{{Name: "Content-Type", Value: tc.contentType}}

			ctx, cancel := context.WithTimeout(context.Background(), 750*time.Millisecond*l7TestTimeoutScale)
			defer cancel()
			resp, _, err := engine.InspectRaw(ctx, req, body)
			if err != nil {
				t.Fatalf("InspectRaw failed: %v", err)
			}
			if resp.Decision != "block" || !resp.Enforced || resp.Score < 90 {
				t.Fatalf("expected enforced block (score>=90), got decision=%s enforced=%t score=%d findings=%+v",
					resp.Decision, resp.Enforced, resp.Score, resp.Findings)
			}
			if !findingByID(resp.Findings, tc.wantRule) {
				t.Fatalf("expected rule %s, got %+v", tc.wantRule, resp.Findings)
			}

			// Base64 socket path (Inspect) must also inspect the full 200 KB body.
			req.BodyBase64 = base64.StdEncoding.EncodeToString(body)
			respB64, err := engine.Inspect(ctx, req)
			if err != nil {
				t.Fatalf("Inspect failed: %v", err)
			}
			if respB64.Decision != "block" || !findingByID(respB64.Findings, tc.wantRule) {
				t.Fatalf("Inspect (base64) missed payload at offset %d: %+v", tc.offset, respB64)
			}
		})
	}

	t.Run("text_plain_with_binary_padding_still_blocks", func(t *testing.T) {
		body := bytes.Repeat([]byte{0x01}, 200_000)
		copy(body[81920:], []byte("%3Cscript%3Ealert(1)%3C/script%3E"))
		resp := l7WAF643Inspect(t, engine, "/submit", "text/plain", body)
		if resp.Decision != "block" || !findingByID(resp.Findings, "L7.XSS.SCRIPT_TAG") {
			t.Fatalf("binary-padded text/plain escaped inspection: %+v", resp)
		}
	})

	t.Run("full_2mib_benign_text_within_budget", func(t *testing.T) {
		body := bytes.Repeat([]byte("harmless benign prose without attack markers; "), 45000) // ~2.02 MiB
		if len(body) > 2<<20 {
			body = body[:2<<20]
		}
		ctx, cancel := context.WithTimeout(context.Background(), 750*time.Millisecond*l7TestTimeoutScale)
		defer cancel()
		resp, _, err := engine.InspectRaw(ctx, L7InspectionRequest{
			Version: l7ProtocolVersion, RequestID: "0123456789abcdef", Method: http.MethodPost,
			Scheme: "https", Host: "example.test", URI: "/notes", RemoteIP: "198.51.100.10",
			Headers: []L7Header{{Name: "Content-Type", Value: "text/plain"}},
		}, body)
		if err != nil {
			t.Fatalf("2 MiB benign text failed: %v", err)
		}
		if resp.Decision == "block" {
			t.Fatalf("2 MiB benign text was blocked: %+v", resp)
		}
	})
}

// TestL7RateLimitDoesNotRotateWithUntrustedHostHeader pins FIND-005:
// rotating Host headers on the same remote IP must NOT reset client or
// sensitive-global rate-limit buckets, and optional allowed_hosts at the L7
// edge rejects unlisted hosts before reaching the upstream.
func TestL7RateLimitDoesNotRotateWithUntrustedHostHeader(t *testing.T) {
	t.Parallel()

	t.Run("client_rate_limit_blocks_rotating_hosts", func(t *testing.T) {
		cfg := l7TestConfig()
		cfg.Mode = "block"
		cfg.ClientRatePerMinute = 1
		cfg.ClientRateBurst = 1
		engine, err := NewL7Engine(cfg, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		engine.SetCanBlockForTest(func() bool { return true })

		reqA := l7Request("/wp-login.php")
		reqA.Method = http.MethodPost
		reqA.Host = "a.example"
		first, err := engine.Inspect(context.Background(), reqA)
		if err != nil {
			t.Fatal(err)
		}
		if first.Decision != "allow" {
			t.Fatalf("first request unexpectedly blocked: %+v", first)
		}

		reqB := l7Request("/wp-login.php")
		reqB.Method = http.MethodPost
		reqB.Host = "b.example"
		second, err := engine.Inspect(context.Background(), reqB)
		if err != nil {
			t.Fatal(err)
		}
		if second.Decision != "block" || !second.RateLimit || !findingByID(second.Findings, "L7.RATE_LIMIT.CLIENT") {
			t.Fatalf("Host rotation bypassed ClientRatePerMinute=1: %+v", second)
		}
	})

	t.Run("sensitive_global_blocks_rotating_untrusted_hosts", func(t *testing.T) {
		cfg := l7TestConfig()
		cfg.Mode = "block"
		cfg.ClientRatePerMinute = 100
		cfg.ClientRateBurst = 100
		cfg.SensitiveRatePerMinute = 100
		cfg.SensitiveRateBurst = 100
		cfg.SensitiveGlobalRatePerMinute = 1
		cfg.SensitiveGlobalRateBurst = 1
		engine, err := NewL7Engine(cfg, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		engine.SetCanBlockForTest(func() bool { return true })

		req1 := l7Request("/wp-login.php")
		req1.Method = http.MethodPost
		req1.RemoteIP = "198.51.100.11"
		req1.Host = "a.example"
		if resp, err := engine.Inspect(context.Background(), req1); err != nil || resp.Decision != "allow" {
			t.Fatalf("first sensitive request failed: resp=%+v err=%v", resp, err)
		}

		req2 := l7Request("/wp-login.php")
		req2.Method = http.MethodPost
		req2.RemoteIP = "198.51.100.12"
		req2.Host = "b.example"
		resp2, err := engine.Inspect(context.Background(), req2)
		if err != nil {
			t.Fatal(err)
		}
		if resp2.Decision != "block" || !resp2.RateLimit || !findingByID(resp2.Findings, "L7.RATE_LIMIT.SENSITIVE_ROUTE_GLOBAL") {
			t.Fatalf("Host rotation bypassed sensitive-global bucket: %+v", resp2)
		}
	})

}

func TestL7EdgeEnforcesOptionalAllowedHosts(t *testing.T) {
	t.Parallel()
	var upstreamLastHost string
	service, engine, client, hits := newL7EdgeFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamLastHost = r.Host
		w.WriteHeader(http.StatusOK)
	}), "block")
	engine.SetCanBlockForTest(func() bool { return true })

	settings := defaultL7FabricSettings(service.RuntimeConfigForTest())
	settings.AllowedHosts = []string{"Allowed.Example.", "alt.example:8443"}
	if err := validateL7FabricSettings(&settings); err != nil {
		t.Fatalf("validateL7FabricSettings failed: %v", err)
	}
	if _, err := applyL7FabricSettings(engine, settings, 1); err != nil {
		t.Fatalf("applyL7FabricSettings failed: %v", err)
	}

	// Canonical match (case/trailing dot) passes and forwards canonical Host.
	reqOK := newL7EdgeRequest(t, http.MethodGet, "/ok", nil)
	reqOK.Host = "ALLOWED.EXAMPLE."
	respOK, err := client.Do(reqOK)
	if err != nil {
		t.Fatal(err)
	}
	respOK.Body.Close()
	if respOK.StatusCode != http.StatusOK || upstreamLastHost != "allowed.example" {
		t.Fatalf("allowed host failed: status=%d upstreamHost=%q", respOK.StatusCode, upstreamLastHost)
	}

	// Port-pinned allowlist entry requires exact port.
	reqPort := newL7EdgeRequest(t, http.MethodGet, "/ok2", nil)
	reqPort.Host = "alt.example:8443"
	respPort, err := client.Do(reqPort)
	if err != nil {
		t.Fatal(err)
	}
	respPort.Body.Close()
	if respPort.StatusCode != http.StatusOK {
		t.Fatalf("port-pinned allowed host rejected: status=%d", respPort.StatusCode)
	}

	hitsBefore := hits.Load()
	for _, badHost := range []string{"evil.example", "alt.example", "a.example"} {
		reqBad := newL7EdgeRequest(t, http.MethodGet, "/blocked", nil)
		reqBad.Host = badHost
		respBad, err := client.Do(reqBad)
		if err != nil {
			t.Fatal(err)
		}
		respBad.Body.Close()
		if respBad.StatusCode != http.StatusForbidden {
			t.Fatalf("disallowed host %q returned status=%d, want 403", badHost, respBad.StatusCode)
		}
	}
	if hits.Load() != hitsBefore {
		t.Fatalf("disallowed hosts reached upstream (%d -> %d)", hitsBefore, hits.Load())
	}
}

// TestL7OversizedMultipartUploadFailsClosedAndChecksExtension pins FIND-016(a).
func TestL7OversizedMultipartUploadFailsClosedAndChecksExtension(t *testing.T) {
	t.Parallel()
	cfg := l7TestConfig()
	cfg.Mode = "block"
	cfg.MaxBodyBytes = 1 << 20
	cfg.MaxUploadBytes = 16 << 10
	cfg.ClientRatePerMinute = 1_000_000
	cfg.ClientRateBurst = 1_000_000

	for _, withAirlock := range []bool{true, false} {
		name := "without_airlock"
		if withAirlock {
			name = "with_airlock"
		}
		t.Run(name, func(t *testing.T) {
			engine, err := NewL7Engine(cfg, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			engine.SetCanBlockForTest(func() bool { return true })
			if withAirlock {
				attachTestAirlock(t, engine)
			}

			// Oversized benign .bin upload must still fail closed (score >= BlockScore 90).
			binBody, binCT := buildMultipartBody(t, []struct {
				field, filename, contentType string
				data                         []byte
			}{
				{field: "file", filename: "archive.bin", contentType: "application/octet-stream", data: bytes.Repeat([]byte("A"), 32<<10)},
			}, nil, nil)
			respBin := l7WAF643Inspect(t, engine, "/upload", binCT, binBody)
			if respBin.Decision != "block" || !respBin.Enforced || respBin.Score < cfg.BlockScore || !findingByID(respBin.Findings, "L7.UPLOAD.SIZE_BUDGET") {
				t.Fatalf("oversized upload failed open: %+v", respBin)
			}

			// Oversized .php upload must also trigger script-capable extension check.
			phpBody, phpCT := buildMultipartBody(t, []struct {
				field, filename, contentType string
				data                         []byte
			}{
				{field: "file", filename: "shell.php", contentType: "application/x-php", data: append([]byte("<?php system($_GET['c']); ?>"), bytes.Repeat([]byte(" "), 32<<10)...)},
			}, nil, nil)
			respPHP := l7WAF643Inspect(t, engine, "/upload", phpCT, phpBody)
			if respPHP.Decision != "block" || !respPHP.Enforced {
				t.Fatalf("oversized PHP upload was not blocked: %+v", respPHP)
			}
			if !findingByID(respPHP.Findings, "L7.UPLOAD.SIZE_BUDGET") || !findingByID(respPHP.Findings, "L7.UPLOAD.SCRIPT_CAPABLE_UPLOAD") {
				t.Fatalf("oversized PHP upload missed SIZE_BUDGET or SCRIPT_CAPABLE_UPLOAD: %+v", respPHP.Findings)
			}
		})
	}
}

// TestL7RawJavaSerializationBytesDetectedWhileBinaryPDFStaysAllowed pins FIND-016(b).
func TestL7RawJavaSerializationBytesDetectedWhileBinaryPDFStaysAllowed(t *testing.T) {
	t.Parallel()
	engine := l7WAF643Engine(t)
	attachTestAirlock(t, engine)

	rawJavaSmall := append([]byte{0xac, 0xed, 0x00, 0x05}, []byte("sr\x00\x11java.util.HashMap")...)
	rawJavaLarge := append(bytes.Repeat([]byte("X"), 80_000), rawJavaSmall...)

	for _, tc := range []struct {
		name string
		ct   string
		body []byte
	}{
		{"small_java_ct", "application/x-java-serialized-object", rawJavaSmall},
		{"small_octet_stream", "application/octet-stream", rawJavaSmall},
		{"large_java_ct", "application/x-java-serialized-object", rawJavaLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := l7Request("/api/object")
			req.Method = http.MethodPost
			req.Headers = []L7Header{{Name: "Content-Type", Value: tc.ct}}
			resp, _, err := engine.InspectRaw(context.Background(), req, tc.body)
			if err != nil {
				t.Fatal(err)
			}
			if resp.Decision != "block" || !resp.Enforced || !findingByID(resp.Findings, "L7.DESERIALIZE.JAVA") {
				t.Fatalf("%s was not blocked by L7.DESERIALIZE.JAVA: %+v", tc.name, resp)
			}
		})
	}

	t.Run("multipart_non_file_field_with_raw_java_blocks", func(t *testing.T) {
		body, ct := buildMultipartBody(t, []struct {
			field, filename, contentType string
			data                         []byte
		}{
			{field: "payload", data: rawJavaSmall},
		}, nil, nil)
		resp := l7WAF643Inspect(t, engine, "/upload", ct, body)
		if resp.Decision != "block" || !findingByID(resp.Findings, "L7.DESERIALIZE.JAVA") {
			t.Fatalf("multipart non-file raw java payload was not blocked: %+v", resp)
		}
	})

	t.Run("multipart_binary_pdf_with_raw_aced0005_in_stream_remains_allowed", func(t *testing.T) {
		pdfStream := append([]byte("%PDF-1.7\n1 0 obj\n<</Filter/FlateDecode>>\nstream\n"), bytes.Repeat([]byte{0xac, 0xed, 0x00, 0x05, 0x73, 0x72}, 12000)...)
		pdfStream = append(pdfStream, []byte("\nendstream\nendobj\n%%EOF\n")...)
		body, ct := buildMultipartBody(t, []struct {
			field, filename, contentType string
			data                         []byte
		}{
			{field: "_attachments[]", filename: "scan.pdf", contentType: "application/pdf", data: pdfStream},
		}, nil, nil)
		resp := l7WAF643Inspect(t, engine, "/?_task=mail&_action=upload", ct, body)
		if resp.Decision != "allow" || resp.Enforced || len(resp.Findings) != 0 {
			t.Fatalf("clean binary PDF with 0xaced0005 stream bytes was blocked/flagged: %+v", resp)
		}
	})
}

// TestL7RulePrefiltersAreNecessaryForAllRegexMatches pins FIND-016(c): every
// regex match across all alternation branches of l7PatternDefinitions must
// satisfy its configured prefilter so no valid rule match is ever dropped.
func TestL7RulePrefiltersAreNecessaryForAllRegexMatches(t *testing.T) {
	t.Parallel()

	explicitSamples := map[string][]string{
		"L7.SQLI.COMMENT_OBFUSCATION": {"*/a", "a*/b", "a /* b", "1/**/oR/**/1=1"},
		"L7.SQLI.MSSQL_GADGET":        {"master . dbo", "msdb . dbo", "master.dbo.xp_cmdshell", "EXEC sp_who", "DECLARE @x int", "CONVERT(varbinary, 1)", "sys.fn_varbintohexstr", "JSON_DEPTH('{}')"},
		"L7.SQLI.SCHEMA_PROBE":        {"union  select  null", "union\tselect\tnull", "information_schema.tables"},
		"L7.SSTI.GADGET":              {"T  ('java')", "T\t('freemarker')", "#{16*8787}", "{{1337*1338}}"},
		"L7.CMD.SHELLSHOCK":           {"( ) { : ; } ;"},
		"L7.NOSQL.DB_CHAIN":           {"db.users.find()"},
	}
	defs := make(map[string]l7PatternDefinition, len(l7PatternDefinitions))
	for _, def := range l7PatternDefinitions {
		defs[def.ID()] = def
	}
	for id, samples := range explicitSamples {
		def, ok := defs[id]
		if !ok {
			t.Fatalf("missing rule %s", id)
		}
		re := regexp.MustCompile(def.Pattern())
		for _, sample := range samples {
			if !re.MatchString(sample) {
				t.Fatalf("test fixture %q did not match %s regex %q", sample, id, def.Pattern())
			}
			if !l7PrefilterMatches(id, strings.ToLower(sample)) {
				t.Fatalf("prefilter dropped matching sample %q for rule %s", sample, id)
			}
		}
	}

	// Automated AST walk across every rule and every alternation branch.
	for _, def := range l7PatternDefinitions {
		re := regexp.MustCompile(def.Pattern())
		parsed, err := syntax.Parse(def.Pattern(), syntax.Perl)
		if err != nil {
			t.Fatalf("syntax.Parse(%s): %v", def.ID(), err)
		}
		samples := synthesizeRegexSamples(parsed, 128)
		if len(samples) == 0 {
			t.Fatalf("failed to synthesize samples for %s", def.ID())
		}
		matched := 0
		for _, sample := range samples {
			if strings.Contains(sample, "\xac\xed") || strings.ContainsAny(sample, "\xc0\xc1") {
				// Raw invalid UTF-8 bytes are handled before ToLower in Detect.
				continue
			}
			if !re.MatchString(sample) {
				continue
			}
			matched++
			if !l7PrefilterMatches(def.ID(), strings.ToLower(sample)) {
				t.Fatalf("rule %s prefilter dropped synthesized match %q", def.ID(), sample)
			}
		}
		if matched == 0 && def.ID() != "L7.DESERIALIZE.JAVA" {
			t.Fatalf("no synthesized sample matched %s", def.ID())
		}
	}
}

func synthesizeRegexSamples(node *syntax.Regexp, limit int) []string {
	if node == nil {
		return []string{""}
	}
	switch node.Op {
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText:
		return []string{""}
	case syntax.OpWordBoundary:
		return []string{""}
	case syntax.OpNoWordBoundary:
		return []string{"a"}
	case syntax.OpLiteral:
		return []string{string(node.Rune)}
	case syntax.OpCharClass:
		if len(node.Rune) >= 2 {
			// Prefer whitespace first so negated classes like [^>] preserve \b word
			// boundaries, then word chars when present.
			for _, preferred := range []rune{' ', 'a', '1'} {
				for i := 0; i+1 < len(node.Rune); i += 2 {
					lo, hi := node.Rune[i], node.Rune[i+1]
					if preferred >= lo && preferred <= hi {
						return []string{string(preferred)}
					}
				}
			}
			return []string{string(node.Rune[0])}
		}
		return []string{"a"}
	case syntax.OpAnyCharNotNL, syntax.OpAnyChar:
		return []string{"a"}
	case syntax.OpCapture:
		if len(node.Sub) > 0 {
			return synthesizeRegexSamples(node.Sub[0], limit)
		}
		return []string{""}
	case syntax.OpQuest, syntax.OpStar:
		// Test both 0-repeat and 2-repeat (e.g., two spaces for \s*) when small.
		inner := synthesizeRegexSamples(node.Sub[0], 4)
		out := []string{""}
		if len(inner) > 0 && inner[0] != "" {
			out = append(out, inner[0], inner[0]+inner[0])
		}
		return out
	case syntax.OpPlus:
		inner := synthesizeRegexSamples(node.Sub[0], 4)
		if len(inner) == 0 {
			return []string{""}
		}
		return []string{inner[0], inner[0] + inner[0]}
	case syntax.OpRepeat:
		inner := synthesizeRegexSamples(node.Sub[0], 4)
		if len(inner) == 0 {
			return []string{""}
		}
		if node.Min == 0 {
			if inner[0] != "" {
				return []string{"", inner[0]}
			}
			return []string{""}
		}
		return []string{strings.Repeat(inner[0], node.Min)}
	case syntax.OpAlternate:
		out := make([]string, 0, len(node.Sub))
		for _, sub := range node.Sub {
			for _, s := range synthesizeRegexSamples(sub, limit) {
				out = append(out, s)
				if len(out) >= limit {
					return out
				}
			}
		}
		return out
	case syntax.OpConcat:
		acc := []string{""}
		for _, sub := range node.Sub {
			parts := synthesizeRegexSamples(sub, 8)
			next := make([]string, 0, len(acc)*len(parts))
			for _, prefix := range acc {
				for _, p := range parts {
					next = append(next, prefix+p)
					if len(next) >= limit {
						break
					}
				}
				if len(next) >= limit {
					break
				}
			}
			acc = next
		}
		return acc
	default:
		return []string{""}
	}
}

// Sanity check: confirm buildMultipartBody helper from l7_body_fastpass_multipart_test.go is reusable.
var _ = multipart.NewWriter
var _ = textproto.MIMEHeader{}
