// STATUS: V6.4.1 AUDIT-FIXES
package edgeproxy

// FIND-023: a chunked GET body must never slip past the WAF's safe-method guard.

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestInspectRequestBlocksChunkedGETBody(t *testing.T) {
	t.Parallel()
	cfg := validConfig()
	request := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/", nil)
	request.TransferEncoding = []string{"chunked"}
	request.ContentLength = -1
	verdict := InspectRequest(request, cfg, allowedSet(cfg))
	if !verdict.Blocked || verdict.Status != http.StatusBadRequest || verdict.Reason != "body_on_safe_method" {
		t.Fatalf("chunked GET body was not blocked: %+v", verdict)
	}
	// A bodyless safe request stays allowed.
	clean := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/", nil)
	if verdict := InspectRequest(clean, cfg, allowedSet(cfg)); verdict.Blocked {
		t.Fatalf("bodyless GET was blocked: %+v", verdict)
	}
}
