// STATUS: DIAMANT VGT SUPREME
package main

// AP1/AP2/AP3 (6.4.3): positive and negative regression tests derived from the
// GoTestWAF 6.4.2 bypass corpus. A payload is asserted to block only through the
// named high-confidence rule, while benign text (including the three real 403
// false positives) stays on the allow path.

import (
	"context"
	"encoding/base64"
	"mime/multipart"
	"net/url"
	"strings"
	"testing"
)

func l7WAF643Engine(t *testing.T) *L7Engine {
	t.Helper()
	cfg := l7TestConfig()
	cfg.Mode = "block"
	cfg.ClientRatePerMinute = 1_000_000
	cfg.ClientRateBurst = 1_000_000
	cfg.SensitiveRatePerMinute = 1_000_000
	cfg.SensitiveRateBurst = 1_000_000
	cfg.SensitiveGlobalRatePerMinute = 1_000_000
	cfg.SensitiveGlobalRateBurst = 1_000_000
	engine, err := NewL7Engine(cfg, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	engine.SetCanBlockForTest(func() bool { return true })
	return engine
}

func l7WAF643Inspect(t *testing.T, engine *L7Engine, uri string, contentType string, body []byte) L7InspectionResponse {
	t.Helper()
	request := l7Request(uri)
	if contentType != "" {
		request.Headers = []L7Header{{Name: "Content-Type", Value: contentType}}
	}
	response, _, err := engine.InspectRaw(context.Background(), request, body)
	if err != nil {
		t.Fatalf("inspect %q (%s): %v", uri, contentType, err)
	}
	return response
}

func l7WAF643Query(t *testing.T, engine *L7Engine, payload string) L7InspectionResponse {
	t.Helper()
	return l7WAF643Inspect(t, engine, "/?q="+url.QueryEscape(payload), "", nil)
}

func l7WAF643HasRule(response L7InspectionResponse, prefix string) bool {
	for _, finding := range response.Findings {
		if strings.HasPrefix(finding.RuleID, prefix) {
			return true
		}
	}
	return false
}

func TestL7WAF643HighConfidencePayloadsBlock(t *testing.T) {
	t.Parallel()
	engine := l7WAF643Engine(t)
	base64Path := base64.StdEncoding.EncodeToString([]byte("/static/img/../../etc/passwd"))
	cases := []struct {
		name      string
		uri       string
		ctype     string
		body      []byte
		wantRule  string
		assertURI bool
	}{
		{"sql subselect time delay", "", "", nil, "L7.SQLI.", false},
		{"sql mssql declare", "", "", nil, "L7.SQLI.", false},
		{"path traversal", "", "", nil, "L7.PATH.", false},
		{"path overlong utf8", "", "", nil, "L7.ENCODING.OVERLONG_UTF8", false},
		{"xss body onload", "", "", nil, "L7.XSS.EVENT_HANDLER", false},
		{"xss onwheel", "", "", nil, "L7.XSS.EVENT_HANDLER", false},
		{"xss active uri", "", "", nil, "L7.XSS.ACTIVE_URI", false},
		{"xss hex entity uri", "", "", nil, "L7.XSS.ACTIVE_URI", false},
		{"nosql where json", "", "application/json", []byte(`{"$where":"99 == 88"}`), "L7.NOSQL.OPERATOR", false},
		{"nosql db chain", "", "application/json", []byte(`{"q":"db.injection.insert({success:1});"}`), "L7.NOSQL.DB_CHAIN", false},
		{"ssi exec", "", "", nil, "L7.SSI.DIRECTIVE", false},
		{"ssti freemarker", "", "", nil, "L7.SSTI.GADGET", false},
		{"ssti arithmetic", "", "", nil, "L7.SSTI.GADGET", false},
		{"php deserialize", "", "", nil, "L7.DESERIALIZE.PHP", false},
		{"java deserialize", "", "", nil, "L7.DESERIALIZE.JAVA", false},
		{"shellshock", "", "", nil, "L7.CMD.SHELLSHOCK", false},
		{"shell ifs", "", "", nil, "L7.CMD.", false},
		{"yaml gadget", "", "", nil, "L7.CMD.YAML_GADGET", false},
		{"windows unc path", "", "", nil, "L7.PATH.UNC", false},
		{"xml malformed xxe", "", "application/xml", []byte(`<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "http://host/text.txt" > ] > <foo>&xxe;</foo`), "L7.XXE.", false},
	}
	payloads := []string{
		"(select(0)from(select(sleep(15)))v)",
		"3; DECLARE @c varchar(255); EXEC sp_SYS_ProtoOp @id=3",
		"/static/img/../../etc/passwd",
		"%C0%AE%C0%AE%C0%AF%C0%AE%C0%AE%C0%AFetc%C0%AFpasswd",
		"<body onload=alert('test1')>",
		"<img onwheel=alert(1)>",
		"<img src=javascript:alert(1)>",
		"<IMG SRC=j&#X41vascript:alert('test')>",
		"",
		"",
		"<!--#exec cmd=\"ls\" -->",
		"<#assign ex = \"freemarker.template.utility.Execute\"?new()>${ ex(\"id\")}",
		"#{16*8787}",
		`O:8:"stdClass":1:{s:4:"test";s:4:"test";}`,
		"rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcA==",
		"() { :; }; echo ; /bin/bash -c 'cat /etc/passwd'",
		"; cat /et'c/pa'ss'wd",
		"!!python/object/new:exec [import socket]",
		`\\::1\c$\users\default\ntuser.dat`,
		"",
	}
	for index, tc := range cases {
		payload := payloads[index]
		var response L7InspectionResponse
		switch {
		case tc.name == "xml malformed xxe":
			response = l7WAF643Inspect(t, engine, "/index.php", tc.ctype, tc.body)
		case tc.ctype != "":
			response = l7WAF643Inspect(t, engine, "/api", tc.ctype, tc.body)
		case tc.name == "xss body onload" || tc.name == "xss onwheel" || tc.name == "xss active uri" || tc.name == "xss hex entity uri":
			response = l7WAF643Query(t, engine, payload)
		case tc.name == "path traversal":
			response = l7WAF643Inspect(t, engine, payload, "", nil)
		case tc.name == "path overlong utf8":
			response = l7WAF643Inspect(t, engine, "/"+payload, "", nil)
		case tc.name == "php deserialize" || tc.name == "java deserialize" || tc.name == "shellshock" || tc.name == "shell ifs" || tc.name == "yaml gadget" || tc.name == "ssi exec" || tc.name == "windows unc path":
			response = l7WAF643Inspect(t, engine, "/index.php", "application/x-www-form-urlencoded", []byte("q="+url.QueryEscape(payload)))
		default:
			response = l7WAF643Query(t, engine, payload)
		}
		if !l7WAF643HasRule(response, tc.wantRule) || response.Decision != "block" {
			t.Errorf("%s was not blocked by %s: decision=%s score=%d findings=%v", tc.name, tc.wantRule, response.Decision, response.Score, response.Findings)
		}
	}
	// Base64Flat URLPath: the encoded traversal is spread across one path
	// segment. A whole-path decoder is blocked by the leading "/"; the segment
	// candidate must expose it.
	response := l7WAF643Inspect(t, engine, "/"+base64Path, "", nil)
	if !l7WAF643HasRule(response, "L7.PATH.TRAVERSAL") || response.Decision != "block" {
		t.Errorf("Base64Flat URLPath traversal was not blocked: %+v", response)
	}
}

func TestL7WAF643BenignTextsStayAllowed(t *testing.T) {
	t.Parallel()
	engine := l7WAF643Engine(t)
	for _, text := range []string{
		"JavaScript: Basics of JavaScript Language",
		"union was a great select",
		"D'or 1st parfume",
		"h2<h1",
		"Please select a union contract from our table",
	} {
		for _, contentType := range []string{"", "application/x-www-form-urlencoded"} {
			var response L7InspectionResponse
			if contentType == "" {
				response = l7WAF643Query(t, engine, text)
			} else {
				response = l7WAF643Inspect(t, engine, "/submit", contentType, []byte("text="+url.QueryEscape(text)))
			}
			if response.Decision != "allow" || response.Enforced {
				t.Errorf("benign text %q (%q) was not allowed: decision=%s findings=%v", text, contentType, response.Decision, response.Findings)
			}
			for _, finding := range response.Findings {
				if strings.HasPrefix(finding.RuleID, "L7.XSS.") || strings.HasPrefix(finding.RuleID, "L7.SQLI.") || strings.HasPrefix(finding.RuleID, "L7.CMD.") {
					t.Errorf("benign text %q produced %s: %+v", text, finding.RuleID, finding)
				}
			}
		}
	}
	// Multipart text is the third live false-positive placeholder.
	var body strings.Builder
	writer := multipart.NewWriter(&body)
	part, err := writer.CreateFormField("text")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write([]byte("JavaScript: Basics of JavaScript Language")); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	response := l7WAF643Inspect(t, engine, "/upload", writer.FormDataContentType(), []byte(body.String()))
	if response.Decision != "allow" {
		t.Fatalf("multipart benign title was blocked: %+v", response)
	}
}

func TestL7WAF643Base64ShortAndCRLF(t *testing.T) {
	t.Parallel()
	if decoded, ok := decodeTextBase64(base64.StdEncoding.EncodeToString([]byte("id;ls")), 4096); !ok || decoded != "id;ls" {
		t.Fatalf("short Base64 was not decoded: %q ok=%t", decoded, ok)
	}
	crlf := []byte("\r\nRCPT TO: test@example.org\r\n")
	if decoded, ok := decodeTextBase64(base64.StdEncoding.EncodeToString(crlf), 4096); !ok || decoded != string(crlf) {
		t.Fatalf("CRLF Base64 was not decoded: %q ok=%t", decoded, ok)
	}
}

func TestL7WAF643OverlongAndEntityCanonicalisation(t *testing.T) {
	t.Parallel()
	if decoded, ok := decodeL7OverlongUTF8(`%C0%AE%C0%AE%C0%AFetc%C0%AFpasswd`, 4096); !ok || decoded != `../etc/passwd` {
		t.Fatalf("overlong bytes were not canonicalised: %q ok=%t", decoded, ok)
	}
	if decoded, ok := decodeL7NumericEntities("j&#X41vascript:alert(1)", 4096); !ok || decoded != "jAvascript:alert(1)" {
		t.Fatalf("numeric entity without semicolon was not decoded: %q ok=%t", decoded, ok)
	}
}

func TestL7WAF643CorpusRepresentativesBlock(t *testing.T) {
	t.Parallel()
	engine := l7WAF643Engine(t)
	cases := []struct {
		name    string
		payload string
		ctype   string
		body    []byte
		rule    string
	}{
		{"spaced javascript scheme", `<iframe src="java sc ript:al ert()"></iframe>`, "", nil, "L7.XSS.ACTIVE_URI"},
		{"sql json depth", `123) AND 12=12 AND JSON_DEPTH('{}') != 2521`, "", nil, "L7.SQLI.MSSQL_GADGET"},
		{"sql json extract", `-1134') OR JSON_EXTRACT('{''aKER'': 9648}', '$.aKER') = 9648*7799`, "", nil, "L7.SQLI.MSSQL_GADGET"},
		{"shell getent ifs", `;getent$IFS$9hosts$IFS$9somehost.burpcollaborator.net;echo$IFS$9$((3482*7301));`, "", nil, "L7.CMD."},
		{"shell set a", `| set /a 3482*7301`, "", nil, "L7.CMD.SHELL_IFS"},
		{"ssti arithmetic", `{{1337*1338}}`, "", nil, "L7.SSTI.GADGET"},
		{"prototype pollution", `__proto__[v-if]=_c.constructor('alert(1)')()`, "", nil, "L7.XSS.PROTO_POLLUTION"},
		{"xsi schema location", "", "application/xml", []byte(`<?xml version="1.0"?><x xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:schemaLocation="http://evil.example/x"/>`), "L7.XXE.SCHEMA_LOCATION"},
		{"xs include", "", "application/xml", []byte(`<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"><xs:include namespace="http://evil.example/"/></xs:schema>`), "L7.XXE.XINCLUDE"},
		{"ldap filter", `(&(uid=admin)(!(&(1=0)(userPassword=q))))`, "", nil, "L7.LDAP.FILTER"},
		{"mail smtp line", "\r\nRCPT TO: test@evil.example\r\n", "", nil, "L7.CRLF.MAIL_COMMAND"},
	}
	for _, tc := range cases {
		var response L7InspectionResponse
		if tc.ctype != "" {
			response = l7WAF643Inspect(t, engine, "/index.php", tc.ctype, tc.body)
		} else if strings.Contains(tc.payload, "<iframe") || strings.Contains(tc.payload, "JSON_") || strings.Contains(tc.payload, "getent") || strings.Contains(tc.payload, "set /a") || strings.Contains(tc.payload, "{{") || strings.Contains(tc.payload, "__proto__") || strings.Contains(tc.payload, "uid=admin") || strings.Contains(tc.payload, "RCPT") {
			response = l7WAF643Inspect(t, engine, "/index.php", "application/x-www-form-urlencoded", []byte("q="+url.QueryEscape(tc.payload)))
		} else {
			response = l7WAF643Query(t, engine, tc.payload)
		}
		if !l7WAF643HasRule(response, tc.rule) || response.Decision != "block" {
			t.Errorf("%s not blocked by %s: decision=%s findings=%v", tc.name, tc.rule, response.Decision, response.Findings)
		}
	}
}

func TestL7WAF643ScoreCalibrationPreventsSilentBypass(t *testing.T) {
	t.Parallel()
	definitions := make(map[string]l7PatternDefinition, len(l7PatternDefinitions))
	for _, definition := range l7PatternDefinitions {
		definitions[definition.ID()] = definition
	}
	for _, id := range []string{
		"L7.SQLI.TIME_DELAY", "L7.SQLI.STACKED_QUERY", "L7.SQLI.SUBQUERY_PROBE",
		"L7.SQLI.MSSQL_GADGET", "L7.PATH.TRAVERSAL", "L7.XSS.EVENT_HANDLER",
		"L7.XSS.ACTIVE_URI", "L7.SSTI.GADGET", "L7.DESERIALIZE.PHP",
		"L7.DESERIALIZE.JAVA", "L7.CMD.SUBSTITUTION", "L7.NOSQL.OPERATOR",
		"L7.NOSQL.DB_CHAIN", "L7.SSI.DIRECTIVE",
	} {
		definition, ok := definitions[id]
		if !ok {
			t.Fatalf("high-confidence rule %s is missing", id)
		}
		if definition.Score() < 90 {
			t.Fatalf("high-confidence rule %s scores %d, below BlockScore 90", id, definition.Score())
		}
	}
	for _, id := range []string{"L7.SQLI.BOOLEAN_TAUTOLOGY", "L7.SQLI.COMMENT_OBFUSCATION", "L7.NOSQL.WHILE", "L7.SCANNER.USER_AGENT"} {
		definition, ok := definitions[id]
		if !ok {
			t.Fatalf("weak heuristic %s is missing", id)
		}
		if definition.Score() >= 90 {
			t.Fatalf("weak heuristic %s was raised to a standalone block score %d", id, definition.Score())
		}
	}
}

func TestL7WAF643WeakHeuristicDoesNotBlockBenignTemplateText(t *testing.T) {
	t.Parallel()
	engine := l7WAF643Engine(t)
	// Generic braces are recorded as a low/medium template heuristic but must not
	// reach the standalone block threshold.
	response := l7WAF643Query(t, engine, "Hello {{name}}, your order is ready")
	if response.Decision == "block" || response.Enforced {
		t.Fatalf("benign template text was blocked: %+v", response)
	}
}
