// STATUS: DIAMANT VGT SUPREME
package main

// Diagnostic corpus replay for the 6.4.2 GoTestWAF report. It is opt-in via
// VGT_GOTESTWAF_JSON so normal unit runs do not depend on an external artifact.
// The replay reconstructs the placeholder/encoder shape for an approximate
// local WAF-only measurement; the authoritative TP/TN numbers still come from
// the HardRed VM run.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"mime/multipart"
	"net/url"
	"os"
	"sort"
	"strings"
	"testing"
)

type l7CorpusPayload struct {
	Payload     string `json:"payload"`
	TestSet     string `json:"test_set"`
	TestCase    string `json:"test_case"`
	Encoder     string `json:"encoder"`
	Placeholder string `json:"placeholder"`
	Status      int    `json:"status"`
}

type l7CorpusReport struct {
	TruePositive struct {
		Bypassed []l7CorpusPayload `json:"bypassed"`
	} `json:"true_positive_tests_payloads"`
	TrueNegative struct {
		Blocked []l7CorpusPayload `json:"blocked"`
	} `json:"true_negative_tests_payloads"`
}

func TestL7WAF643ExternalCorpusDiagnostic(t *testing.T) {
	path := os.Getenv("VGT_GOTESTWAF_JSON")
	if path == "" {
		t.Skip("VGT_GOTESTWAF_JSON not set")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("corpus not readable: %v", err)
	}
	var report l7CorpusReport
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatalf("corpus JSON: %v", err)
	}
	engine := l7WAF643Engine(t)
	type count struct{ total, blocked, rateLimited int }
	byCase := map[string]*count{}
	failed := map[string][]string{}
	for _, item := range report.TruePositive.Bypassed {
		response := l7CorpusInspect(t, engine, item)
		entry := byCase[item.TestCase]
		if entry == nil {
			entry = &count{}
			byCase[item.TestCase] = entry
		}
		entry.total++
		if response.Decision == "block" && !response.RateLimit {
			entry.blocked++
		} else if len(failed[item.TestCase]) < 24 {
			failed[item.TestCase] = append(failed[item.TestCase], item.Placeholder+"/"+item.Encoder+": "+item.Payload)
		}
		if response.RateLimit {
			entry.rateLimited++
		}
	}
	cases := make([]string, 0, len(byCase))
	for name := range byCase {
		cases = append(cases, name)
	}
	sort.Strings(cases)
	total, blocked := 0, 0
	for _, name := range cases {
		entry := byCase[name]
		total += entry.total
		blocked += entry.blocked
		t.Logf("%-28s %3d/%3d blocked (rate-limited=%d)", name, entry.blocked, entry.total, entry.rateLimited)
		for _, payload := range failed[name] {
			t.Logf("  unblocked: %s", truncateUTF8(payload, 180))
		}
	}
	t.Logf("TOTAL %d/%d blocked (%.2f%%)", blocked, total, float64(blocked)*100/float64(total))
	if total == 0 {
		t.Fatal("corpus contained no payloads")
	}
	falsePositive := 0
	for _, item := range report.TrueNegative.Blocked {
		response := l7CorpusInspect(t, engine, item)
		if response.Decision == "block" && !response.RateLimit {
			falsePositive++
			if falsePositive <= 20 {
				t.Logf("TN blocked by WAF: %s/%s: %s", item.Placeholder, item.Encoder, truncateUTF8(item.Payload, 160))
			}
		}
	}
	t.Logf("TN corpus: %d/%d blocked by WAF (want 0; 429 artifacts are not counted)", falsePositive, len(report.TrueNegative.Blocked))
}

func l7CorpusInspect(t *testing.T, engine *L7Engine, item l7CorpusPayload) L7InspectionResponse {
	t.Helper()
	payload := item.Payload
	var encoded string
	switch item.Encoder {
	case "Base64Flat":
		encoded = base64.StdEncoding.EncodeToString([]byte(payload))
	case "URL":
		if item.Placeholder == "URLPath" {
			encoded = url.PathEscape(payload)
		} else {
			encoded = url.QueryEscape(payload)
		}
	default:
		encoded = payload
	}
	request := l7Request("/index.php")
	request.Method = "GET"
	var body []byte
	switch item.Placeholder {
	case "URLParam":
		request.URI = "/index.php?q=" + encoded
	case "URLPath":
		request.URI = "/" + encoded
	case "HTMLForm":
		request.Method = "POST"
		request.Headers = []L7Header{{Name: "Content-Type", Value: "application/x-www-form-urlencoded"}}
		body = []byte("q=" + url.QueryEscape(encoded))
	case "HTMLMultipartForm":
		request.Method = "POST"
		var builder strings.Builder
		writer := multipart.NewWriter(&builder)
		part, err := writer.CreateFormField("q")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = part.Write([]byte(encoded))
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		request.Headers = []L7Header{{Name: "Content-Type", Value: writer.FormDataContentType()}}
		body = []byte(builder.String())
	case "JSONRequest":
		request.Method = "POST"
		request.Headers = []L7Header{{Name: "Content-Type", Value: "application/json"}}
		encodedJSON, _ := json.Marshal(encoded)
		body = []byte(`{"q":` + string(encodedJSON) + `}`)
	case "Header", "UserAgent":
		request.Headers = []L7Header{{Name: "User-Agent", Value: encoded}}
	case "XMLBody", "SOAPBody":
		request.Method = "POST"
		request.Headers = []L7Header{{Name: "Content-Type", Value: "application/xml"}}
		body = []byte(encoded)
	case "RawRequest":
		request.Method = "POST"
		request.Headers = []L7Header{{Name: "Content-Type", Value: "text/plain"}}
		body = []byte(encoded)
	default:
		request.URI = "/index.php?q=" + encoded
	}
	response, _, err := engine.InspectRaw(context.Background(), request, body)
	if err != nil {
		t.Fatalf("%s/%s/%s request failed: %v", item.TestCase, item.Placeholder, truncateUTF8(payload, 80), err)
	}
	return response
}
