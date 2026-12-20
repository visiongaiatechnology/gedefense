package updater

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/pqc"
)

// TestVerifyRejectsWrongPinnedKey proves the pinned anchor is enforced.
func TestVerifyRejectsWrongPinnedKey(t *testing.T) {
	t.Parallel()
	signer := newTestSigner(t)
	other := newTestSigner(t)
	updater, err := New(Config{RootDir: t.TempDir(), PinnedReleasePublicKey: other.publicKey(), Now: testFixedTime})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	material := buildBundleMaterial(t, signer, "6.4.0")
	if _, verifyErr := stageAndVerify(t, updater, material, VerifyOptions{}); !errors.Is(verifyErr, ErrSignatureInvalid) {
		t.Fatalf("wrong pinned key: got %v, want ErrSignatureInvalid", verifyErr)
	}
}

// TestVerifyRejectsTamperedSignature covers a modified signature field.
func TestVerifyRejectsTamperedSignature(t *testing.T) {
	t.Parallel()
	updater, signer := newTestUpdater(t)
	material := buildBundleMaterial(t, signer, "6.4.0")
	material.document.Signature = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x42}, 64))
	material.files[ManifestFileName] = materialFilesManifest(t, material)
	if _, err := stageAndVerify(t, updater, material, VerifyOptions{}); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("tampered signature: got %v, want ErrSignatureInvalid", err)
	}
}

// TestVerifyRejectsTamperedArtifactBytes covers bytes changed after signing.
func TestVerifyRejectsTamperedArtifactBytes(t *testing.T) {
	t.Parallel()
	updater, signer := newTestUpdater(t)
	material := buildBundleMaterial(t, signer, "6.4.0")
	material.files["bin/gedefense-control"] = []byte("tampered payload\n")
	if _, err := stageAndVerify(t, updater, material, VerifyOptions{}); !errors.Is(err, ErrArtifactHashMismatch) {
		t.Fatalf("tampered artifact: got %v, want ErrArtifactHashMismatch", err)
	}
}

// TestVerifyRejectsResignedManifestDigestMismatch covers a validly signed
// manifest whose digest and SHA256SUMS disagree with the artifact bytes.
func TestVerifyRejectsResignedManifestDigestMismatch(t *testing.T) {
	t.Parallel()
	updater, signer := newTestUpdater(t)
	material := buildBundleMaterial(t, signer, "6.4.0")
	resignMaterial(t, signer, material, func(envelope *releaseManifestEnvelope) {
		artifact := envelope.Artifacts["bin/gedefense-control"]
		artifact.SHA256 = digits(64)
		envelope.Artifacts["bin/gedefense-control"] = artifact
	})
	if _, err := stageAndVerify(t, updater, material, VerifyOptions{}); !errors.Is(err, ErrArtifactHashMismatch) {
		t.Fatalf("manifest/checksum mismatch: got %v, want ErrArtifactHashMismatch", err)
	}
}

// TestVerifyRejectsMalformedChecksums covers all strict SHA256SUMS violations.
func TestVerifyRejectsMalformedChecksums(t *testing.T) {
	t.Parallel()
	cases := map[string][]byte{
		"empty":            []byte("\n"),
		"comment":          []byte("# comment\n"),
		"single space":     []byte(digits(64) + " bin/gedefense-control\n"),
		"uppercase digest": []byte("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA  bin/gedefense-control\n"),
		"unknown path":     []byte(digits(64) + "  etc/passwd\n"),
		"duplicate":        []byte(digits(64) + "  bin/gedefense-control\n" + digits(64) + "  bin/gedefense-control\n"),
		"crlf":             []byte(digits(64) + "  bin/gedefense-control\r\n"),
	}
	for name, checksums := range cases {
		t.Run(name, func(t *testing.T) {
			updater, signer := newTestUpdater(t)
			material := buildBundleMaterial(t, signer, "6.4.0")
			material.files[ChecksumsFileName] = checksums
			if _, err := stageAndVerify(t, updater, material, VerifyOptions{}); !errors.Is(err, ErrChecksumsInvalid) {
				t.Fatalf("malformed checksums: got %v, want ErrChecksumsInvalid", err)
			}
		})
	}
}

// TestVerifyManifestPolicyRejections covers the manifest/envelope policy.
func TestVerifyManifestPolicyRejections(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		mutate  func(*releaseManifestEnvelope)
		wantErr error
	}{
		{
			name:    "wrong schema",
			mutate:  func(envelope *releaseManifestEnvelope) { envelope.Schema = "vgt.gedefense.release.v2" },
			wantErr: ErrManifestInvalid,
		},
		{
			name:    "wrong product",
			mutate:  func(envelope *releaseManifestEnvelope) { envelope.Product = "Other Product" },
			wantErr: ErrManifestInvalid,
		},
		{
			name:    "wrong version",
			mutate:  func(envelope *releaseManifestEnvelope) { envelope.Version = "6.4.1" },
			wantErr: ErrManifestVersion,
		},
		{
			name:    "wrong channel",
			mutate:  func(envelope *releaseManifestEnvelope) { envelope.Channel = "beta" },
			wantErr: ErrManifestChannel,
		},
		{
			name:    "missing timestamp",
			mutate:  func(envelope *releaseManifestEnvelope) { envelope.CreatedAt = time.Time{} },
			wantErr: ErrManifestInvalid,
		},
		{
			name:    "future timestamp",
			mutate:  func(envelope *releaseManifestEnvelope) { envelope.CreatedAt = testFixedTime().Add(48 * time.Hour) },
			wantErr: ErrManifestInvalid,
		},
		{
			name: "missing toolchain",
			mutate: func(envelope *releaseManifestEnvelope) {
				delete(envelope.Toolchains, "go")
			},
			wantErr: ErrManifestToolchain,
		},
		{
			name: "wrong toolchain version",
			mutate: func(envelope *releaseManifestEnvelope) {
				envelope.Toolchains["go"] = "go1.26.0"
			},
			wantErr: ErrManifestToolchain,
		},
		{
			name: "older go patch rejected",
			mutate: func(envelope *releaseManifestEnvelope) {
				envelope.Toolchains["go"] = "go1.27.4"
			},
			wantErr: ErrManifestToolchain,
		},
		{
			name: "malformed go toolchain rejected",
			mutate: func(envelope *releaseManifestEnvelope) {
				envelope.Toolchains["go"] = "go1.27"
			},
			wantErr: ErrManifestToolchain,
		},
		{
			name: "older rust nightly rejected",
			mutate: func(envelope *releaseManifestEnvelope) {
				envelope.Toolchains["rust-ebpf"] = "nightly-2026-07-01"
			},
			wantErr: ErrManifestToolchain,
		},
		{
			name: "malformed rust nightly rejected",
			mutate: func(envelope *releaseManifestEnvelope) {
				envelope.Toolchains["rust-ebpf"] = "nightly-invalid"
			},
			wantErr: ErrManifestToolchain,
		},
		{
			name: "unknown artifact path",
			mutate: func(envelope *releaseManifestEnvelope) {
				envelope.Artifacts["etc/passwd"] = releaseArtifact{SHA256: digits(64), Size: 1}
			},
			wantErr: ErrManifestArtifact,
		},
		{
			name: "missing artifact",
			mutate: func(envelope *releaseManifestEnvelope) {
				delete(envelope.Artifacts, "lib/gedefense/gedefense-ebpf")
			},
			wantErr: ErrManifestArtifact,
		},
		{
			name: "malformed digest",
			mutate: func(envelope *releaseManifestEnvelope) {
				artifact := envelope.Artifacts["bin/gedefense-access"]
				artifact.SHA256 = "zz"
				envelope.Artifacts["bin/gedefense-access"] = artifact
			},
			wantErr: ErrManifestArtifact,
		},
		{
			name: "zero artifact size",
			mutate: func(envelope *releaseManifestEnvelope) {
				artifact := envelope.Artifacts["bin/gedefense-access"]
				artifact.Size = 0
				envelope.Artifacts["bin/gedefense-access"] = artifact
			},
			wantErr: ErrManifestArtifact,
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			updater, signer := newTestUpdater(t)
			material := buildBundleMaterial(t, signer, "6.4.0")
			resignMaterial(t, signer, material, testCase.mutate)
			if _, err := stageAndVerify(t, updater, material, VerifyOptions{}); !errors.Is(err, testCase.wantErr) {
				t.Fatalf("got %v, want %v", err, testCase.wantErr)
			}
		})
	}
}

// TestVerifyRejectsManifestTrailingData and unknown fields.
func TestVerifyRejectsManifestDocumentAbuse(t *testing.T) {
	t.Parallel()
	updater, signer := newTestUpdater(t)
	t.Run("trailing data", func(t *testing.T) {
		material := buildBundleMaterial(t, signer, "6.4.0")
		material.files[ManifestFileName] = append(material.files[ManifestFileName], []byte("{}\n")...)
		if _, err := stageAndVerify(t, updater, material, VerifyOptions{}); !errors.Is(err, ErrManifestInvalid) {
			t.Fatalf("trailing data: got %v, want ErrManifestInvalid", err)
		}
	})
	t.Run("unknown field", func(t *testing.T) {
		material := buildBundleMaterial(t, signer, "6.4.0")
		var document map[string]any
		if err := json.Unmarshal(material.files[ManifestFileName], &document); err != nil {
			t.Fatalf("unmarshal manifest: %v", err)
		}
		document["unexpected"] = true
		raw, err := json.Marshal(document)
		if err != nil {
			t.Fatalf("marshal manifest: %v", err)
		}
		material.files[ManifestFileName] = raw
		if _, err := stageAndVerify(t, updater, material, VerifyOptions{}); !errors.Is(err, ErrManifestInvalid) {
			t.Fatalf("unknown field: got %v, want ErrManifestInvalid", err)
		}
	})
}

// TestVerifyMissingBundleFiles covers mandatory file enforcement.
func TestVerifyMissingBundleFiles(t *testing.T) {
	t.Parallel()
	updater, signer := newTestUpdater(t)
	t.Run("missing manifest", func(t *testing.T) {
		material := buildBundleMaterial(t, signer, "6.4.0")
		delete(material.files, ManifestFileName)
		if _, err := stageAndVerify(t, updater, material, VerifyOptions{}); !errors.Is(err, ErrMissingBundleFile) {
			t.Fatalf("missing manifest: got %v, want ErrMissingBundleFile", err)
		}
	})
	t.Run("missing checksums", func(t *testing.T) {
		material := buildBundleMaterial(t, signer, "6.4.0")
		delete(material.files, ChecksumsFileName)
		if _, err := stageAndVerify(t, updater, material, VerifyOptions{}); !errors.Is(err, ErrMissingBundleFile) {
			t.Fatalf("missing checksums: got %v, want ErrMissingBundleFile", err)
		}
	})
	t.Run("missing artifact", func(t *testing.T) {
		material := buildBundleMaterial(t, signer, "6.4.0")
		delete(material.files, "libexec/gedefense-core")
		if _, err := stageAndVerify(t, updater, material, VerifyOptions{}); !errors.Is(err, ErrMissingBundleFile) {
			t.Fatalf("missing artifact: got %v, want ErrMissingBundleFile", err)
		}
	})
	t.Run("missing VERSION", func(t *testing.T) {
		material := buildBundleMaterial(t, signer, "6.4.0")
		delete(material.files, VersionFileName)
		staged, err := updater.Stage(DirectorySource(material.writeDir(t)))
		if staged != nil {
			_ = updater.Discard(staged)
		}
		if !errors.Is(err, ErrMissingBundleFile) {
			t.Fatalf("missing VERSION: got %v, want ErrMissingBundleFile", err)
		}
	})
}

// TestVerifyVERSIONMismatch covers a bundle whose VERSION does not match the
// signed manifest version.
func TestVerifyVERSIONMismatch(t *testing.T) {
	t.Parallel()
	updater, signer := newTestUpdater(t)
	material := buildBundleMaterial(t, signer, "6.4.0")
	material.files[VersionFileName] = []byte("6.4.1\n")
	if _, err := stageAndVerify(t, updater, material, VerifyOptions{}); !errors.Is(err, ErrManifestVersion) {
		t.Fatalf("VERSION mismatch: got %v, want ErrManifestVersion", err)
	}
}

// TestVerifyRejectsExtraBundleFile proves the strict allowlist.
func TestVerifyRejectsExtraBundleFile(t *testing.T) {
	t.Parallel()
	updater, signer := newTestUpdater(t)
	material := buildBundleMaterial(t, signer, "6.4.0")
	material.files["bin/extra-binary"] = []byte("not allowed")
	if _, err := stageAndVerify(t, updater, material, VerifyOptions{}); !errors.Is(err, ErrUnexpectedBundleFile) {
		t.Fatalf("extra file: got %v, want ErrUnexpectedBundleFile", err)
	}
}

// TestHybridVerification covers the post-quantum hybrid envelope paths.
func TestHybridVerification(t *testing.T) {
	t.Parallel()
	t.Run("optional hybrid verified", func(t *testing.T) {
		signer := newTestSigner(t)
		material := buildBundleMaterial(t, signer, "6.4.0")
		updater, _ := newHybridTestUpdater(t, material, signer, false)
		verified, err := stageAndVerify(t, updater, material, VerifyOptions{})
		if err != nil {
			t.Fatalf("hybrid verification: %v", err)
		}
		if !verified.HybridVerified {
			t.Fatal("hybrid envelope must be verified and reported")
		}
	})
	t.Run("required hybrid missing envelope", func(t *testing.T) {
		signer := newTestSigner(t)
		material := buildBundleMaterial(t, signer, "6.4.0")
		config := Config{RootDir: t.TempDir(), PinnedReleasePublicKey: signer.publicKey(), Now: testFixedTime, RequireHybrid: true}
		attachHybrid(t, material, &config)
		delete(material.files, HybridEnvelopeFileName)
		updater, err := New(config)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		verified, verifyErr := stageAndVerify(t, updater, material, VerifyOptions{})
		if verified != nil || !errors.Is(verifyErr, ErrHybridRequired) {
			t.Fatalf("missing required hybrid: got %v, want ErrHybridRequired", verifyErr)
		}
	})
	t.Run("envelope without verifier fails closed", func(t *testing.T) {
		signer := newTestSigner(t)
		material := buildBundleMaterial(t, signer, "6.4.0")
		config := Config{RootDir: t.TempDir(), PinnedReleasePublicKey: signer.publicKey(), Now: testFixedTime}
		attachHybrid(t, material, &config)
		config.HybridVerifier = nil
		updater, err := New(config)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if _, verifyErr := stageAndVerify(t, updater, material, VerifyOptions{}); !errors.Is(verifyErr, ErrHybridVerifierMissing) {
			t.Fatalf("no verifier: got %v, want ErrHybridVerifierMissing", verifyErr)
		}
	})
	t.Run("invalid SLH-DSA part", func(t *testing.T) {
		signer := newTestSigner(t)
		material := buildBundleMaterial(t, signer, "6.4.0")
		updater, _ := newHybridTestUpdater(t, material, signer, false)
		updater.config.HybridVerifier.(*testSLHVerifier).accept = false
		if _, verifyErr := stageAndVerify(t, updater, material, VerifyOptions{}); !errors.Is(verifyErr, ErrHybridInvalid) {
			t.Fatalf("invalid SLH part: got %v, want ErrHybridInvalid", verifyErr)
		}
	})
	t.Run("invalid ML-DSA-87 part", func(t *testing.T) {
		signer := newTestSigner(t)
		material := buildBundleMaterial(t, signer, "6.4.0")
		updater, _ := newHybridTestUpdater(t, material, signer, false)
		raw := append([]byte(nil), material.files[HybridEnvelopeFileName]...)
		// Hybrid envelope layout v1 from control/pqc: 24-byte fixed header,
		// then domain bytes, then the optional key ids and both fixed-length
		// signatures (ML-DSA-87 first).
		const pqcHybridEnvelopeHeaderSize = 24
		offset := pqcHybridEnvelopeHeaderSize + len(pqc.DomainReleaseManifest)
		raw[offset] ^= 0x01
		material.files[HybridEnvelopeFileName] = raw
		if _, verifyErr := stageAndVerify(t, updater, material, VerifyOptions{}); !errors.Is(verifyErr, ErrHybridInvalid) {
			t.Fatalf("invalid ML-DSA-87 part: got %v, want ErrHybridInvalid", verifyErr)
		}
	})
	t.Run("JSON wrapper variant", func(t *testing.T) {
		signer := newTestSigner(t)
		material := buildBundleMaterial(t, signer, "6.4.0")
		updater, _ := newHybridTestUpdater(t, material, signer, false)
		raw := material.files[HybridEnvelopeFileName]
		delete(material.files, HybridEnvelopeFileName)
		wrapper, err := json.Marshal(hybridEnvelopeJSON{EnvelopeBase64: base64.RawURLEncoding.EncodeToString(raw)})
		if err != nil {
			t.Fatalf("marshal wrapper: %v", err)
		}
		material.files[HybridEnvelopeJSONFileName] = wrapper
		if _, verifyErr := stageAndVerify(t, updater, material, VerifyOptions{}); verifyErr != nil {
			t.Fatalf("JSON hybrid wrapper: %v", verifyErr)
		}
	})
	t.Run("both hybrid variants rejected", func(t *testing.T) {
		signer := newTestSigner(t)
		material := buildBundleMaterial(t, signer, "6.4.0")
		updater, _ := newHybridTestUpdater(t, material, signer, false)
		material.files[HybridEnvelopeJSONFileName] = []byte(`{"envelope_base64":""}`)
		staged, err := updater.Stage(DirectorySource(material.writeDir(t)))
		if staged != nil {
			_ = updater.Discard(staged)
		}
		if !errors.Is(err, ErrUnexpectedBundleFile) {
			t.Fatalf("both hybrid variants: got %v, want ErrUnexpectedBundleFile", err)
		}
	})
	t.Run("required hybrid without keys rejected at config", func(t *testing.T) {
		signer := newTestSigner(t)
		if _, err := New(Config{RootDir: t.TempDir(), PinnedReleasePublicKey: signer.publicKey(), Now: testFixedTime, RequireHybrid: true}); !errors.Is(err, ErrConfig) {
			t.Fatalf("RequireHybrid without keys: got %v, want ErrConfig", err)
		}
	})
	t.Run("envelope without ML key", func(t *testing.T) {
		signer := newTestSigner(t)
		material := buildBundleMaterial(t, signer, "6.4.0")
		config := Config{RootDir: t.TempDir(), PinnedReleasePublicKey: signer.publicKey(), Now: testFixedTime}
		attachHybrid(t, material, &config)
		config.HybridMLDSAPublicKey = nil
		updater, err := New(config)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if _, verifyErr := stageAndVerify(t, updater, material, VerifyOptions{}); !errors.Is(verifyErr, ErrHybridInvalid) {
			t.Fatalf("missing ML key: got %v, want ErrHybridInvalid", verifyErr)
		}
	})
}

// TestVerifyStageThenTamper covers tampering between Stage and Verify: the
// staged inventory digest check rejects the modified file before manifest
// verification.
func TestVerifyStageThenTamper(t *testing.T) {
	t.Parallel()
	updater, signer := newTestUpdater(t)
	material := buildBundleMaterial(t, signer, "6.4.0")
	staged, err := updater.Stage(DirectorySource(material.writeDir(t)))
	if err != nil {
		t.Fatalf("Stage: %v", err)
	}
	t.Cleanup(func() { _ = updater.Discard(staged) })
	if err := os.WriteFile(filepath.Join(staged.Path, "VERSION"), []byte("9.9.9\n"), 0o644); err != nil {
		t.Fatalf("tamper staged VERSION: %v", err)
	}
	if _, verifyErr := updater.Verify(staged, VerifyOptions{}); !errors.Is(verifyErr, ErrArtifactHashMismatch) {
		t.Fatalf("staged file tamper: got %v, want ErrArtifactHashMismatch", verifyErr)
	}
}

// TestVerifyAllowsNewerToolchainMinimums ensures A/B bundles built with newer
// patched toolchains remain accepted while respecting the security floor.
func TestVerifyAllowsNewerToolchainMinimums(t *testing.T) {
	t.Parallel()
	updater, signer := newTestUpdater(t)
	material := buildBundleMaterial(t, signer, "6.4.1")
	resignMaterial(t, signer, material, func(envelope *releaseManifestEnvelope) {
		envelope.Toolchains["go"] = "go1.27.9"
		envelope.Toolchains["node"] = "v22.17.0"
		envelope.Toolchains["rust"] = "1.98.0"
		envelope.Toolchains["rust-ebpf"] = "nightly-2026-08-01"
		envelope.Toolchains["bpf-linker"] = "0.10.4"
	})
	verified, err := stageAndVerify(t, updater, material, VerifyOptions{})
	if err != nil {
		t.Fatalf("newer patched toolchains rejected: %v", err)
	}
	if verified.VersionString != "6.4.1" {
		t.Fatalf("got version %q, want 6.4.1", verified.VersionString)
	}
}
