// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package witness

// POINT 4 / P4-T2: request execution and response decoding of the hardened
// witness HTTP client. Moved from control/witness_client.go.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
)

func (c *witnessHTTPClient) endpointURL(path string) string {
	return strings.TrimRight(c.endpoint.String(), "/") + path
}

func (c *witnessHTTPClient) doJSON(ctx context.Context, path string, body []byte) ([]byte, error) {
	attempts := c.retry + 1
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		if attempt > 0 {
			backoff := c.backoff
			for i := 1; i < attempt; i++ {
				backoff *= 2
				if backoff > time.Hour {
					backoff = time.Hour
				}
			}
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if c.sleep != nil {
				c.sleep(backoff)
				if err := ctx.Err(); err != nil {
					return nil, err
				}
			} else {
				timer := time.NewTimer(backoff)
				select {
				case <-ctx.Done():
					timer.Stop()
					return nil, ctx.Err()
				case <-timer.C:
				}
			}
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpointURL(path), bytes.NewReader(body))
		if err != nil {
			return nil, &ClientError{Reason: "request could not be built", Permanent: true}
		}
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Accept", "application/json")
		if c.bearer != "" {
			request.Header.Set("Authorization", "Bearer "+c.bearer)
		}
		response, err := c.http.Do(request)
		if err != nil {
			if errors.Is(err, errWitnessRedirectRefused) {
				return nil, &ClientError{Reason: "redirect refused", Permanent: true}
			}
			if witnessPermanent(err) {
				// A pin refusal is a trust decision, not a transient network
				// condition; retrying it would only produce a request storm.
				return nil, err
			}
			lastErr = &ClientError{Reason: "network error"}
			continue
		}
		data, readErr := io.ReadAll(io.LimitReader(response.Body, c.maxResponse+1))
		_ = response.Body.Close()
		if readErr != nil {
			lastErr = &ClientError{Reason: "response could not be read"}
			continue
		}
		if int64(len(data)) > c.maxResponse {
			return nil, &ClientError{Reason: "response exceeds the 64 KiB bound", Permanent: true}
		}
		switch {
		case response.StatusCode >= 200 && response.StatusCode < 300:
			return data, nil
		case response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden:
			// A pin/auth answer is not retried: a retry storm is exactly what a
			// misconfigured transport anchor would produce.
			return nil, &ClientError{Reason: "authorization or pin rejected", Permanent: true, Auth: true}
		case response.StatusCode >= 300 && response.StatusCode < 400:
			// A redirect the transport did not follow (or one without a Location
			// header) is a permanent protocol violation, never a transient condition.
			return nil, &ClientError{Reason: "redirect refused", Permanent: true}
		case response.StatusCode >= 400 && response.StatusCode < 500:
			return nil, &ClientError{Reason: "request permanently rejected", Permanent: true}
		default:
			lastErr = &ClientError{Reason: "witness server error"}
		}
	}
	return nil, lastErr
}

// Challenge fetches and accepts one fresh, single-use nonce.
func (c *witnessHTTPClient) Challenge(ctx context.Context) (string, error) {
	data, err := c.doJSON(ctx, "/v1/challenge", []byte("{}"))
	if err != nil {
		return "", err
	}
	var answer struct {
		Challenge string `json:"challenge"`
	}
	decoder := json.NewDecoder(bytes.NewReader(bytes.TrimSpace(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&answer); err != nil {
		return "", &ClientError{Reason: "challenge answer is malformed", Permanent: true}
	}
	if err := c.challenges.issue(answer.Challenge, c.now()); err != nil {
		return "", &ClientError{Reason: "challenge answer was rejected", Permanent: true}
	}
	return answer.Challenge, nil
}

// Push sends one checkpoint and verifies the signed receipt. The checkpoint must
// carry a challenge issued by Challenge.
func (c *witnessHTTPClient) Push(ctx context.Context, checkpoint WitnessCheckpoint) (WitnessReceipt, error) {
	if err := c.challenges.claim(checkpoint.Challenge, c.now()); err != nil {
		return WitnessReceipt{}, &ClientError{Reason: err.Error(), Permanent: true}
	}
	body, err := EncodeWitnessCheckpoint(checkpoint)
	if err != nil {
		return WitnessReceipt{}, &ClientError{Reason: "checkpoint is not encodable", Permanent: true}
	}
	data, err := c.doJSON(ctx, "/v1/checkpoint", body)
	if err != nil {
		return WitnessReceipt{}, err
	}
	var answer struct {
		Receipt json.RawMessage `json:"receipt"`
	}
	decoder := json.NewDecoder(bytes.NewReader(bytes.TrimSpace(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&answer); err != nil || len(answer.Receipt) == 0 {
		return WitnessReceipt{}, &ClientError{Reason: "receipt answer is malformed", Permanent: true}
	}
	receipt, err := DecodeWitnessReceipt(answer.Receipt)
	if err != nil {
		return WitnessReceipt{}, &ClientError{Reason: "receipt was rejected: " + err.Error(), Permanent: true}
	}
	if receipt.CheckpointID != checkpoint.CheckpointID {
		return WitnessReceipt{}, &ClientError{Reason: "receipt does not bind the sent checkpoint", Permanent: true}
	}
	if c.receiptKey != nil {
		if err := VerifyWitnessReceipt(receipt, c.receiptKey); err != nil {
			return WitnessReceipt{}, &ClientError{Reason: "receipt signature was rejected", Permanent: true}
		}
	}
	if acceptedAt, parseErr := time.Parse(time.RFC3339, receipt.AcceptedAt); parseErr != nil || acceptedAt.After(c.now().Add(witnessFutureSkew)) {
		return WitnessReceipt{}, &ClientError{Reason: "receipt timestamp is not plausible", Permanent: true}
	}
	c.seqMu.Lock()
	defer c.seqMu.Unlock()
	if receipt.WitnessSeq <= c.lastSeq {
		return WitnessReceipt{}, &ClientError{Reason: "receipt sequence is not strictly monotonic", Permanent: true}
	}
	c.lastSeq = receipt.WitnessSeq
	return receipt, nil
}

// LastWitnessSeq returns the highest verified witness sequence.
func (c *witnessHTTPClient) LastWitnessSeq() uint64 {
	c.seqMu.Lock()
	defer c.seqMu.Unlock()
	return c.lastSeq
}

// ChallengePending reports whether an accepted nonce is still waiting for a push.
func (c *witnessHTTPClient) ChallengePending() bool { return c.challenges.pending(c.now()) }
