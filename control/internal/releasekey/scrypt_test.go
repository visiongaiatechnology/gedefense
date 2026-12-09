// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package releasekey

import (
	"encoding/hex"
	"errors"
	"testing"
)

// Official RFC 7914 Section 12 scrypt test vectors. The production parameter set
// is fixed by doc.go; these vectors prove the ROMix/BlockMix/Salsa20-8/PBKDF2
// composition, not a tunable cost.
func TestScryptRFC7914Vectors(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		password string
		salt     string
		n        int
		r        int
		p        int
		want     string
	}{
		{"empty", "", "", 16, 1, 1,
			"77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906"},
		{"password-nacl-p16", "password", "NaCl", 1024, 8, 16,
			"fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b3731622eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640"},
		{"pleaseletmein", "pleaseletmein", "SodiumChloride", 16384, 8, 1,
			"7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887"},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			got, err := scryptKeyWithMemoryLimit([]byte(testCase.password), []byte(testCase.salt), testCase.n, testCase.r, testCase.p, 64, 256<<20)
			if err != nil {
				t.Fatalf("scrypt: %v", err)
			}
			if hex.EncodeToString(got) != testCase.want {
				t.Fatalf("scrypt(%q,%q,N=%d,r=%d,p=%d) mismatch", testCase.password, testCase.salt, testCase.n, testCase.r, testCase.p)
			}
		})
	}
}

func TestScryptRejectsInvalidParameters(t *testing.T) {
	t.Parallel()
	cases := []struct{ n, r, p, keyLen int }{
		{0, 1, 1, 64}, {3, 1, 1, 64}, {16, 0, 1, 64}, {16, 1, 0, 64}, {16, 1, 1, 0},
	}
	for _, invalid := range cases {
		if _, err := scryptKey([]byte("p"), []byte("s"), invalid.n, invalid.r, invalid.p, invalid.keyLen); err == nil {
			t.Fatalf("invalid parameters accepted: %+v", invalid)
		}
	}
	if _, err := scryptKeyWithMemoryLimit([]byte("p"), []byte("s"), 1024, 8, 1, 64, 1024); !errors.Is(err, ErrScryptParams) {
		t.Fatalf("memory limit not enforced: %v", err)
	}
}
