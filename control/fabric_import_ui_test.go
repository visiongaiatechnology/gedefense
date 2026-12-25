// STATUS: GOLD
package main

import (
	"regexp"
	"strings"
	"testing"
)

// The import preview is a two-stage flow: fabric-surface.js parses the uploaded
// bundle and awaits previewFabricImport(bundle), then retains the returned token
// for applyFabricImport(). api() only serializes the explicit `json` option, so
// passing `body` silently sent an empty request. These source-contract tests
// mirror the existing embedded-web contract tests and fail on the exact
// regression that shipped in §11 #13.
var (
	fabricPreviewWrapperPattern = regexp.MustCompile(`(?s)export const previewFabricImport\s*=\s*bundle\s*=>\s*api\('/api/v1/settings/import/preview',\s*\{(.*?)\}\s*\);`)
	fabricPreviewCallerPattern  = regexp.MustCompile(`await\s+previewFabricImport\s*\(\s*bundle\s*\)`)
)

func validateFabricImportPreviewSource(apiSource, surfaceSource string) []string {
	var errs []string
	wrapper := fabricPreviewWrapperPattern.FindStringSubmatch(apiSource)
	if wrapper == nil {
		errs = append(errs, "api.js: previewFabricImport wrapper for /api/v1/settings/import/preview not found")
	} else {
		options := wrapper[1]
		if !regexp.MustCompile(`\bjson\s*:\s*bundle\b`).MatchString(options) {
			errs = append(errs, "api.js: previewFabricImport must pass `json: bundle` so api() serializes the body")
		}
		if regexp.MustCompile(`\bbody\s*:`).MatchString(options) {
			errs = append(errs, "api.js: previewFabricImport must not pass options.body (api() ignores it)")
		}
		if regexp.MustCompile(`\bheaders\s*:`).MatchString(options) {
			errs = append(errs, "api.js: previewFabricImport must not hand-roll Content-Type; api() owns it for json bodies")
		}
	}
	if !strings.Contains(apiSource, "body = JSON.stringify(options.json)") {
		errs = append(errs, "api.js: api() no longer serializes options.json into the request body")
	}
	if !fabricPreviewCallerPattern.MatchString(surfaceSource) {
		errs = append(errs, "fabric-surface.js: import flow must await previewFabricImport(bundle)")
	}
	if !regexp.MustCompile(`pending\s*=\s*preview\s*;`).MatchString(surfaceSource) {
		errs = append(errs, "fabric-surface.js: preview result must be retained for the apply stage")
	}
	return errs
}

func TestFabricImportPreviewSendsBundleAsJSON(t *testing.T) {
	apiSource := embeddedWebFile(t, "api.js")
	surfaceSource := embeddedWebFile(t, "fabric-surface.js")
	for _, problem := range validateFabricImportPreviewSource(apiSource, surfaceSource) {
		t.Fatal(problem)
	}
}

func TestFabricImportPreviewValidatorCatchesBodySerializationRegression(t *testing.T) {
	apiSource := embeddedWebFile(t, "api.js")
	surfaceSource := embeddedWebFile(t, "fabric-surface.js")
	broken := strings.Replace(apiSource,
		"json: bundle",
		"body: JSON.stringify(bundle),\n  headers: { 'Content-Type': 'application/json' }", 1)
	if broken == apiSource {
		t.Fatal("self-test fixture did not replace the preview wrapper; update the regression test")
	}
	errs := validateFabricImportPreviewSource(broken, surfaceSource)
	if len(errs) == 0 {
		t.Fatal("validator accepted the known options.body regression")
	}
	joined := strings.Join(errs, "\n")
	if !strings.Contains(joined, "must pass `json: bundle`") || !strings.Contains(joined, "options.body") {
		t.Fatalf("validator did not report the expected body regression: %s", joined)
	}
}
