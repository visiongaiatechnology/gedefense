package main

// FIND-009 bounded body chunking (head + middle sample + tail) for the L7
// normalizer. Split out of l7_candidates.go to keep the touched file under the
// VGT 500-line rule.

import "strings"

func (n *L7Normalizer) addTextChunks(cfg L7Config, out *l7NormalizedRequest, location string, body []byte) {
	const chunkSize = 16 << 10
	const overlap = 256
	// M4.4: bound how many text chunks one request may inspect. The head chunks
	// are inspected in order and the final chunk is always included, so a payload
	// at either end is still seen while the middle of a multi-megabyte body cannot
	// exhaust the inspection budget. Direct payloads anywhere in a large body are
	// additionally covered by the raw fast pass.
	const chunkBudget = 4
	for index, start := 0, 0; start < len(body); index++ {
		if index >= chunkBudget {
			// FIND-009: an unsampled middle was a blind spot for encoded payloads.
			// Inspect one bounded middle chunk plus the final chunk; the raw fast
			// pass still covers direct markers anywhere in the body.
			midStart := len(body)/2 - chunkSize/2
			if midStart < 0 {
				midStart = 0
			}
			if midStart > start && midStart < len(body) {
				midEnd := midStart + chunkSize
				if midEnd > len(body) {
					midEnd = len(body)
				}
				n.addCandidate(cfg, out, location, strings.ToValidUTF8(string(body[midStart:midEnd]), " "))
			}
			tailStart := len(body) - chunkSize
			if tailStart < 0 {
				tailStart = 0
			}
			if tailStart > start {
				n.addCandidate(cfg, out, location, strings.ToValidUTF8(string(body[tailStart:]), " "))
			}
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
		start = end - overlap
	}
}
