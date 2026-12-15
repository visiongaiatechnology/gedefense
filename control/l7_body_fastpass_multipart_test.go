// STATUS: DIAMANT VGT SUPREME
package main

import (
	"bytes"
	"context"
	"mime/multipart"
	"net/textproto"
	"strings"
	"testing"
)

func buildMultipartBody(t *testing.T, parts []struct {
	field       string
	filename    string
	contentType string
	data        []byte
}, preamble, epilogue []byte) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	if len(preamble) > 0 {
		buf.Write(preamble)
	}
	mw := multipart.NewWriter(&buf)
	for _, p := range parts {
		if p.filename != "" {
			h := make(textproto.MIMEHeader)
			h.Set("Content-Disposition", `form-data; name="`+p.field+`"; filename="`+p.filename+`"`)
			if p.contentType != "" {
				h.Set("Content-Type", p.contentType)
			}
			w, err := mw.CreatePart(h)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write(p.data); err != nil {
				t.Fatal(err)
			}
			continue
		}
		w, err := mw.CreateFormField(p.field)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(p.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	if len(epilogue) > 0 {
		buf.Write(epilogue)
	}
	return buf.Bytes(), mw.FormDataContentType()
}

func TestL7LargeMultipartBinaryPDFAllowsCleanUploadAndBlocksHostileCases(t *testing.T) {
	engine := l7WAF643Engine(t)
	airlock, err := NewAirlockInspector(t.TempDir(), 4<<20)
	if err != nil {
		t.Fatal(err)
	}
	engine.airlock = airlock
	for i, d := range engine.detectors {
		if _, ok := d.(l7UploadDetector); ok {
			engine.detectors[i] = l7UploadDetector{live: engine.live, airlock: airlock}
		}
	}

	// Simulate a compressed PDF (> 64 KiB) containing binary bytes that would
	// match L7.CMD.SUBSTITUTION (`...` and $(...)) if scanned as raw text.
	streamNoise := bytes.Repeat([]byte("abc`xyz$(123)<tag>1234567890"), 3500) // ~98 KiB
	pdfBytes := append([]byte("%PDF-1.7\n1 0 obj\n<</Filter/FlateDecode>>\nstream\n"), streamNoise...)
	pdfBytes = append(pdfBytes, []byte("\nendstream\nendobj\n%%EOF\n")...)

	t.Run("benign large binary PDF attachment with raw <?, <?xpacket, and <% sequences is allowed", func(t *testing.T) {
		binaryHeader := []byte("<?xpacket begin='' id='W5M0MpCehiHzreSzNTczkc9d'?><?\x8f\xaa<%\xa1\xf3\xe2\x00\xff")
		withBinaryTags := append(append([]byte("%PDF-1.7\n"), binaryHeader...), pdfBytes...)
		body, ct := buildMultipartBody(t, []struct {
			field, filename, contentType string
			data                         []byte
		}{
			{field: "_token", data: []byte("roundcube_csrf_token_value")},
			{field: "_attachments[]", filename: "Rechnung_2026_12.pdf", contentType: "application/pdf", data: withBinaryTags},
		}, nil, nil)
		resp := l7WAF643Inspect(t, engine, "/?_task=mail&_remote=1&_from=compose&_action=upload", ct, body)
		if resp.Decision != "allow" || resp.Enforced || len(resp.Findings) != 0 {
			t.Fatalf("clean large PDF upload with binary <?/<%% bytes was blocked/flagged: %+v", resp)
		}
	})

	t.Run("real PHP short-echo and JSP/ASP polyglots inside uploaded PDF still block", func(t *testing.T) {
		for _, tag := range [][]byte{
			[]byte("<?=system('id')?>"),
			[]byte("<%= request.getParameter(\"c\") %>"),
		} {
			polyPDF := append(append([]byte(nil), pdfBytes...), tag...)
			body, ct := buildMultipartBody(t, []struct {
				field, filename, contentType string
				data                         []byte
			}{
				{field: "_attachments[]", filename: "poly.pdf", contentType: "application/pdf", data: polyPDF},
			}, nil, nil)
			resp := l7WAF643Inspect(t, engine, "/?_task=mail&_action=upload", ct, body)
			if resp.Decision != "block" || !resp.Enforced || !findingByID(resp.Findings, "L7.UPLOAD.POLYGLOT_SCRIPT_INJECTION") {
				t.Fatalf("real polyglot %q inside uploaded PDF was not blocked: %+v", tag, resp)
			}
		}
	})

	t.Run("malware marker inside large uploaded file still blocks", func(t *testing.T) {
		eicarStream := append(append([]byte(nil), pdfBytes...), []byte("X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")...)
		body, ct := buildMultipartBody(t, []struct {
			field, filename, contentType string
			data                         []byte
		}{
			{field: "_attachments[]", filename: "infected.pdf", contentType: "application/pdf", data: eicarStream},
		}, nil, nil)
		resp := l7WAF643Inspect(t, engine, "/?_task=mail&_action=upload", ct, body)
		if resp.Decision != "block" || !resp.Enforced || !findingByID(resp.Findings, "L7.MALWARE.EICAR") {
			t.Fatalf("EICAR inside large PDF upload was not blocked: %+v", resp)
		}
	})

	t.Run("malicious small text field alongside large clean PDF still blocks", func(t *testing.T) {
		body, ct := buildMultipartBody(t, []struct {
			field, filename, contentType string
			data                         []byte
		}{
			{field: "subject", data: []byte("$(cat /etc/passwd)")},
			{field: "_attachments[]", filename: "ok.pdf", contentType: "application/pdf", data: pdfBytes},
		}, nil, nil)
		resp := l7WAF643Inspect(t, engine, "/?_task=mail&_action=upload", ct, body)
		if resp.Decision != "block" || !resp.Enforced || !findingByID(resp.Findings, "L7.CMD.SUBSTITUTION") {
			t.Fatalf("hostile text field alongside large PDF was not blocked: %+v", resp)
		}
	})

	t.Run("large non-file text field still triggers fast pass", func(t *testing.T) {
		largeField := []byte(strings.Repeat("harmless comment filler; ", 3500) + "<?php system($_GET['cmd']); ?>")
		body, ct := buildMultipartBody(t, []struct {
			field, filename, contentType string
			data                         []byte
		}{
			{field: "comment", data: largeField},
		}, nil, nil)
		resp := l7WAF643Inspect(t, engine, "/comment", ct, body)
		if resp.Decision != "block" || !resp.Enforced || !findingByID(resp.Findings, "L7.CODE.PHP_TAG") {
			t.Fatalf("large malicious text form field was not blocked: %+v", resp)
		}
	})

	t.Run("malicious filename alongside large PDF still blocks", func(t *testing.T) {
		body, ct := buildMultipartBody(t, []struct {
			field, filename, contentType string
			data                         []byte
		}{
			{field: "_attachments[]", filename: "doc_$(id).pdf", contentType: "application/pdf", data: pdfBytes},
		}, nil, nil)
		resp := l7WAF643Inspect(t, engine, "/?_task=mail&_action=upload", ct, body)
		if resp.Decision != "block" || !resp.Enforced || !findingByID(resp.Findings, "L7.CMD.SUBSTITUTION") {
			t.Fatalf("malicious filename was not blocked: %+v", resp)
		}
	})

	t.Run("preamble and epilogue smuggling are blocked", func(t *testing.T) {
		preamble := []byte(strings.Repeat("pad ", 20000) + "<?php eval($_POST['x']); ?>\r\n")
		bodyPre, ctPre := buildMultipartBody(t, []struct {
			field, filename, contentType string
			data                         []byte
		}{
			{field: "ok", data: []byte("hello")},
		}, preamble, nil)
		respPre := l7WAF643Inspect(t, engine, "/upload", ctPre, bodyPre)
		if respPre.Decision != "block" || !respPre.Enforced {
			t.Fatalf("multipart preamble smuggling was not blocked: %+v", respPre)
		}

		epilogue := []byte("\r\n" + strings.Repeat("pad ", 20000) + "<?php eval($_POST['y']); ?>")
		bodyEpi, ctEpi := buildMultipartBody(t, []struct {
			field, filename, contentType string
			data                         []byte
		}{
			{field: "ok", data: []byte("hello")},
		}, nil, epilogue)
		respEpi := l7WAF643Inspect(t, engine, "/upload", ctEpi, bodyEpi)
		if respEpi.Decision != "block" || !respEpi.Enforced {
			t.Fatalf("multipart epilogue smuggling was not blocked: %+v", respEpi)
		}
	})

	t.Run("spoofed multipart content-type on raw non-multipart body still blocks", func(t *testing.T) {
		rawAttack := []byte(strings.Repeat("x ", 40000) + "<?php system($_GET['cmd']); ?>")
		req := l7Request("/upload")
		req.Headers = []L7Header{
			{Name: "Content-Type", Value: "multipart/form-data; boundary=not-present-anywhere"},
		}
		resp, _, err := engine.InspectRaw(context.Background(), req, rawAttack)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if resp.Decision != "block" || !resp.Enforced {
			t.Fatalf("spoofed multipart header bypassed L7 fast pass: %+v", resp)
		}
	})
}

func BenchmarkL7InspectLargeMultipartPDF2MiB(b *testing.B) {
	cfg := defaultConfig().L7
	cfg.Mode = "block"
	cfg.MaxBodyBytes = 8 << 20
	cfg.MaxUploadBytes = 8 << 20
	cfg.MaxEnvelopeBytes = 12 << 20
	cfg.MaxInspectionBytes = 10 << 20
	cfg.ClientRatePerMinute = 1_000_000
	cfg.ClientRateBurst = 1_000_000
	engine := l7BenchEngine(b, cfg)
	airlock, err := NewAirlockInspector(b.TempDir(), int64(cfg.MaxUploadBytes))
	if err != nil {
		b.Fatal(err)
	}
	engine.airlock = airlock
	for i, d := range engine.detectors {
		if _, ok := d.(l7UploadDetector); ok {
			engine.detectors[i] = l7UploadDetector{live: engine.live, airlock: airlock}
		}
	}

	pdfBytes := append([]byte("%PDF-1.7\n1 0 obj\n<</Filter/FlateDecode>>\nstream\n"), bytes.Repeat([]byte("abc`xyz$(123)<tag>1234567890"), 75000)...)
	pdfBytes = append(pdfBytes, []byte("\nendstream\nendobj\n%%EOF\n")...)

	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	h := make(textproto.MIMEHeader)
	h.Set("Content-Disposition", `form-data; name="_attachments[]"; filename="Rechnung_2MiB.pdf"`)
	h.Set("Content-Type", "application/pdf")
	part, err := mw.CreatePart(h)
	if err != nil {
		b.Fatal(err)
	}
	if _, err := part.Write(pdfBytes); err != nil {
		b.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		b.Fatal(err)
	}
	body := buf.Bytes()
	req := l7Request("/?_task=mail&_action=upload")
	req.Headers = []L7Header{{Name: "Content-Type", Value: mw.FormDataContentType()}}
	ctx := context.Background()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		resp, _, inspectErr := engine.InspectRaw(ctx, req, body)
		if inspectErr != nil || resp.Decision != "allow" {
			b.Fatalf("unexpected inspect result: resp=%+v err=%v", resp, inspectErr)
		}
	}
}
