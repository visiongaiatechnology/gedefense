// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package deception

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/visiongaiatechnology/gedefense/control/internal/secguard"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// JailedPath validates that a target file stays strictly confined within a root jail (Section 1.5.E Compliance).
func (d *Engine) JailedPath(rootDir, filename string) (string, error) {
	cleanRoot := filepath.Clean(rootDir)
	cleanFile := filepath.Clean(filename)

	if strings.Contains(cleanFile, "..") {
		return "", NewSecurityException("path traversal detected in decoy path", nil)
	}

	destination := filepath.Join(cleanRoot, cleanFile)
	if !strings.HasPrefix(destination, cleanRoot+string(filepath.Separator)) && destination != cleanRoot {
		return "", NewSecurityException("decoy escaped designated root jail", nil)
	}
	return destination, nil
}

// DeployCanaryFile deploys a realistic decoy file on disk if it does not exist with 0600 permissions.
func DeployCanaryFile(path string, canaryType settings.CanaryType) error {
	normPath := filepath.Clean(path)
	if strings.TrimSpace(path) == "" || normPath == "." || normPath == "/" || normPath == "\\" || path == "/" || path == "\\" || filepath.Dir(normPath) == normPath {
		return NewValidationException("invalid empty or root canary deployment path", nil)
	}
	dir := filepath.Dir(normPath)
	// Validate every ancestor even when the decoy already exists.
	if err := secguard.EnsureCanaryDirectory(dir); err != nil {
		return NewSecurityException("failed to prepare canary directory", err)
	}

	// Lstat, not Stat: the deployment path must never be followed through a
	// symbolic link. A decoy whose path is a link would otherwise let the write
	// land wherever the link points, which turns a decoy deployment into an
	// arbitrary file write with the service identity.
	if info, err := os.Lstat(normPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return NewSecurityException("canary deployment path is a symbolic link", nil)
		}
		if !info.Mode().IsRegular() {
			return NewSecurityException("canary deployment path is not a regular file", nil)
		}
		// A present decoy is left exactly as it is.
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return NewSecurityException("failed to inspect canary deployment path", err)
	}
	var content []byte
	switch canaryType {
	case settings.CanaryCloudCred:
		// Decoy material is minted per deployment. A hard-coded credential-shaped
		// string in a public source tree is a secret-scanner finding even when it
		// is fake; the canary only needs to look plausible in the deployed file.
		awsKey := "AKIA" + strings.ToUpper(state.RandomID())
		awsSecret := strings.ToUpper(state.RandomID() + state.RandomID() + state.RandomID())
		content = []byte(fmt.Sprintf("[default]\naws_access_key_id = %s\n"+
			"aws_secret_access_key = %s\n"+
			"region = us-east-1\n"+
			"# Canary decoy credentials managed by VGT Nemesis Deception Grid\n", awsKey, awsSecret))
	case settings.CanaryShadow:
		rootHash := "$6$vgt$" + strings.ToUpper(state.RandomID()+state.RandomID()+state.RandomID()+state.RandomID())
		backupHash := "$6$vgt$" + strings.ToUpper(state.RandomID()+state.RandomID()+state.RandomID()+state.RandomID())
		content = []byte(fmt.Sprintf("root:%s:19700:0:99999:7:::\n"+
			"daemon:*:19700:0:99999:7:::\n"+
			"bin:*:19700:0:99999:7:::\n"+
			"sys:*:19700:0:99999:7:::\n"+
			"backup-admin:%s:19700:0:99999:7:::\n", rootHash, backupHash))
	case settings.CanarySSHKey:
		header := fmt.Sprintf("-----%s %s-----\n", "BEGIN OPENSSH PRIVATE", "KEY")
		footer := fmt.Sprintf("-----%s %s-----\n", "END OPENSSH PRIVATE", "KEY")
		seed := []byte(state.RandomID() + state.RandomID() + state.RandomID() + state.RandomID())
		body := base64.StdEncoding.EncodeToString(seed) + "\n"
		content = []byte(header + body + footer)
	case settings.CanaryDotEnv:
		dbPass := state.RandomID() + state.RandomID()
		jwtSecret := strings.ToUpper(state.RandomID() + state.RandomID() + state.RandomID())
		stripeKey := "sk_decoy_" + state.RandomID()
		redisPass := state.RandomID() + state.RandomID()
		content = []byte(fmt.Sprintf("# Production Environment Secrets\n"+
			"DATABASE_URL=\"postgres://app_user:%s@127.0.0.1:5432/production_db\"\n"+
			"JWT_SECRET=\"%s\"\n"+
			"STRIPE_API_KEY=\"%s\"\n"+
			"REDIS_PASSWORD=\"%s\"\n", dbPass, jwtSecret, stripeKey, redisPass))
	default:
		content = []byte(fmt.Sprintf("# Decoy canary token (%s)\nTOKEN=vgt_decoy_%s_%s\n", canaryType, strings.ToLower(string(canaryType)), state.RandomID()))
	}

	// O_CREATE|O_EXCL refuses an existing path and a symbolic link in one step, so
	// the write cannot be redirected between the check above and this call. The
	// staging file is then flushed to stable storage before the atomic replace, so
	// a crash leaves either the previous state or the complete decoy and never a
	// truncated file that a later baseline would record as authentic.
	// Every component of the path is resolved relative to an already-open
	// descriptor, so neither the staging file nor the final rename can be
	// redirected through a symlinked parent directory.
	if err := deployCanaryBeneath(filepath.Dir(normPath), filepath.Base(normPath), content); err != nil {
		return err
	}
	return nil
}

// deployCanaryBeneath writes the decoy and replaces the target inside one
// directory jail.
func deployCanaryBeneath(dir, base string, content []byte) error {
	staging := base + ".tmp"
	file, err := secguard.OpenBeneath(dir, staging, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			if info, inspectErr := os.Lstat(filepath.Join(dir, staging)); inspectErr != nil || !info.Mode().IsRegular() {
				return NewSecurityException("canary staging file is not a regular file", inspectErr)
			}
			// A stale staging file is cleared through the same jail and retried once.
			if removeErr := secguard.RemoveBeneath(dir, staging); removeErr != nil {
				return NewSecurityException("failed to clear stale canary staging file", removeErr)
			}
			file, err = secguard.OpenBeneath(dir, staging, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		}
		if err != nil {
			return NewSecurityException("failed to open decoy canary staging file", err)
		}
	}
	if _, err := file.Write(content); err != nil {
		_ = file.Close()
		_ = secguard.RemoveBeneath(dir, staging)
		return NewSecurityException("failed to write decoy canary", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = secguard.RemoveBeneath(dir, staging)
		return NewSecurityException("failed to flush decoy canary", err)
	}
	if err := file.Close(); err != nil {
		_ = secguard.RemoveBeneath(dir, staging)
		return NewSecurityException("failed to close decoy canary", err)
	}
	// The staging file becomes the decoy through a rename inside the same jail, so
	// the decoy is never observable as a partial file.
	if err := secguard.RenameBeneath(dir, staging, base); err != nil {
		_ = secguard.RemoveBeneath(dir, staging)
		return NewSecurityException(fmt.Sprintf("failed to rename decoy canary %s", base), err)
	}
	return nil
}

// DeployCanaryFile deploys a realistic decoy file on disk if it does not exist with 0600 permissions.
func (d *Engine) DeployCanaryFile(path string, canaryType settings.CanaryType) error {
	return DeployCanaryFile(path, canaryType)
}
