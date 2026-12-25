// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package deception

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

// canaryMaterial derives deterministic decoy material from the deployment's
// authenticated HMAC key. The same revision therefore re-deploys byte-identical
// decoys (so the core's idempotent "exists" check is meaningful and a restart
// cannot mint a new "authentic" file), while a different installation renders
// different bait without any hard-coded credential-looking literals in a public
// source tree.
func (d *Engine) canaryMaterial(path string, canaryType settings.CanaryType, label string, length int) string {
	if length < 1 {
		length = 1
	}
	mac := hmac.New(sha256.New, d.hmacKey)
	mac.Write([]byte(canaryContentMACDomain))
	mac.Write([]byte(filepath.Clean(path) + "|" + string(canaryType) + "|" + label))
	encoded := hex.EncodeToString(mac.Sum(nil))
	if length > len(encoded) {
		length = len(encoded)
	}
	return encoded[:length]
}

// CanaryContent renders the decoy body used by the privileged transport. The
// shapes mirror the historical local files so existing detections and operator
// expectations stay valid; only the values are derived, not random per call.
//
// Historical name: canaryContent (root wrapper method for the frozen
// deception_test.go seam).
func (d *Engine) CanaryContent(path string, canaryType settings.CanaryType) []byte {
	switch canaryType {
	case settings.CanaryCloudCred:
		accessKey := "AKIA" + strings.ToUpper(d.canaryMaterial(path, canaryType, "key", 16))
		secretKey := strings.ToUpper(d.canaryMaterial(path, canaryType, "secret", 40))
		return []byte(fmt.Sprintf("[default]\naws_access_key_id = %s\n"+
			"aws_secret_access_key = %s\n"+
			"region = us-east-1\n"+
			"# Canary decoy credentials managed by VGT Nemesis Deception Grid\n", accessKey, secretKey))
	case settings.CanaryShadow:
		rootHash := "$6$vgt$" + strings.ToUpper(d.canaryMaterial(path, canaryType, "root", 40))
		backupHash := "$6$vgt$" + strings.ToUpper(d.canaryMaterial(path, canaryType, "backup", 40))
		return []byte(fmt.Sprintf("root:%s:19700:0:99999:7:::\n"+
			"daemon:*:19700:0:99999:7:::\n"+
			"bin:*:19700:0:99999:7:::\n"+
			"sys:*:19700:0:99999:7:::\n"+
			"backup-admin:%s:19700:0:99999:7:::\n", rootHash, backupHash))
	case settings.CanarySSHKey:
		seed := d.canaryMaterial(path, canaryType, "ssh", 48)
		raw, decodeErr := hex.DecodeString(seed)
		if decodeErr != nil {
			raw = []byte(seed)
		}
		header := fmt.Sprintf("-----%s %s-----\n", "BEGIN OPENSSH PRIVATE", "KEY")
		footer := fmt.Sprintf("-----%s %s-----\n", "END OPENSSH PRIVATE", "KEY")
		return []byte(header + base64.StdEncoding.EncodeToString(raw) + "\n" + footer)
	case settings.CanaryDotEnv:
		dbPass := d.canaryMaterial(path, canaryType, "db", 20)
		jwtSecret := strings.ToUpper(d.canaryMaterial(path, canaryType, "jwt", 32))
		stripeKey := "sk_decoy_" + d.canaryMaterial(path, canaryType, "stripe", 24)
		redisPass := d.canaryMaterial(path, canaryType, "redis", 20)
		return []byte(fmt.Sprintf("# Production Environment Secrets\n"+
			"DATABASE_URL=\"postgres://app_user:%s@127.0.0.1:5432/production_db\"\n"+
			"JWT_SECRET=\"%s\"\n"+
			"STRIPE_API_KEY=\"%s\"\n"+
			"REDIS_PASSWORD=\"%s\"\n", dbPass, jwtSecret, stripeKey, redisPass))
	default:
		return []byte(fmt.Sprintf("# Decoy canary token (%s)\nTOKEN=vgt_decoy_%s_%s\n",
			canaryType, strings.ToLower(string(canaryType)), d.canaryMaterial(path, canaryType, "token", 16)))
	}
}
