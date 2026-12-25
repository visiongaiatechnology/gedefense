package l7

// FIND-004: bounded full-body text chunking for the L7 normalizer. Every chunk
// across the body up to MaxBodyBytes/MaxInspectionBytes is inspected so encoded
// payloads beyond 64 KiB cannot fall into an unsampled gap.

import (
	"strings"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
)

func (n *L7Normalizer) addTextChunks(cfg config.L7Config, out *NormalizedRequest, location string, body []byte) {
	chunkSize := 16 << 10
	if cfg.MaxValueBytes > 0 && cfg.MaxValueBytes < chunkSize {
		chunkSize = cfg.MaxValueBytes
	}
	overlap := MinInt(256, chunkSize/2)
	for start := 0; start < len(body); {
		if len(out.Candidates) >= cfg.MaxDecodedValues || out.CandidateBytes >= cfg.MaxInspectionBytes {
			out.CandidateBudgetExceeded = true
			return
		}
		end := start + chunkSize
		if end > len(body) {
			end = len(body)
		}
		chunk := body[start:end]
		n.addCandidate(cfg, out, location, strings.ToValidUTF8(string(chunk), " "))
		if out.CandidateBudgetExceeded {
			return
		}
		if end == len(body) {
			break
		}
		next := end - overlap
		if next <= start {
			next = end
		}
		start = next
	}
}

func l7NeedsSQLCanonicalization(v string) bool {
	if len(v) == 0 {
		return false
	}
	if v[0] == ' ' || v[len(v)-1] == ' ' {
		return true
	}
	return strings.Contains(v, "--") || strings.Contains(v, "/*") || strings.Contains(v, "  ") || strings.ContainsAny(v, "\t\n\r\v\f")
}

func l7LooksLikeBase64Token(v string) bool {
	trimmed := strings.TrimSpace(v)
	if len(trimmed) < 8 || len(trimmed)%4 == 1 {
		return false
	}
	for i := 0; i < len(trimmed); i++ {
		b := trimmed[i]
		if (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '+' || b == '/' || b == '-' || b == '_' || b == '=' {
			continue
		}
		return false
	}
	return true
}

func l7LooksLikeHexToken(v string) bool {
	trimmed := strings.TrimSpace(v)
	trimmed = strings.TrimPrefix(trimmed, "0x")
	if len(trimmed) < 16 || len(trimmed)%2 != 0 {
		return false
	}
	for i := 0; i < len(trimmed); i++ {
		b := trimmed[i]
		if (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F') {
			continue
		}
		return false
	}
	return true
}
