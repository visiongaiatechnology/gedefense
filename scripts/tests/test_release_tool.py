#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 VisionGaia Technology
# SPDX-License-Identifier: AGPL-3.0-only
# STATUS: DIAMANT VGT SUPREME
"""Tests for scripts/release-tool.py derive-release-key (AP 27, Point 1).

Only PUBLIC cross-language fixtures are pinned. The clearly test-only passphrase
is passed through the environment/stdin in a subprocess; no private seed or key
is ever written to the repository.
"""

from __future__ import annotations

import base64
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "scripts" / "release-tool.py"
PASSPHRASE = "VGT-AP27-CROSS-LANGUAGE-TEST-ONLY-PASSPHRASE"

# Public fixtures shared with control/internal/releasekey/derive_test.go.
ED25519_PUBLIC = "7227c4661130687e7b7f1e9cc09e0aa93f84c9c5c09fea55a9e92b1cccc53031"
ED25519_KEY_ID = "ed25519:d76b092c16d9267f"
LEGACY_SIGNER_ID = "ed25519:7227c4661130687e"
ED25519_SHA256 = "d76b092c16d9267fab963211aa630916554cabdd99b7125ea67fe6093bffa3a7"


def run_cli(args: list[str], stdin: bytes | None = None, env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[bytes]:
    environment = os.environ.copy()
    environment.pop("VGT_RELEASE_MASTER_PASSPHRASE", None)
    if env_extra:
        environment.update(env_extra)
    return subprocess.run(
        [sys.executable, str(CLI), *args],
        input=stdin,
        capture_output=True,
        env=environment,
        check=False,
    )


def derive_document(extra: list[str] | None = None, stdin: bytes | None = None, env_extra: dict[str, str] | None = None) -> tuple[dict, subprocess.CompletedProcess[bytes]]:
    environment = {"VGT_RELEASE_MASTER_PASSPHRASE": PASSPHRASE}
    if env_extra is not None:
        environment = env_extra
    result = run_cli(["derive-release-key", *(extra or [])], stdin=stdin, env_extra=environment)
    if result.returncode != 0:
        raise AssertionError(f"derive-release-key failed: {result.returncode}\n{result.stderr.decode(errors='replace')}")
    return json.loads(result.stdout), result


class ReleaseToolDeriveTests(unittest.TestCase):
    def test_deterministic_public_fixture(self) -> None:
        first, _ = derive_document()
        second, _ = derive_document()
        for document in (first, second):
            ed25519 = document["ed25519"]
            self.assertEqual(ed25519["public_key_hex"], ED25519_PUBLIC)
            self.assertEqual(ed25519["key_id"], ED25519_KEY_ID)
            self.assertEqual(ed25519["legacy_signer_id"], LEGACY_SIGNER_ID)
            self.assertEqual(ed25519["sha256"], ED25519_SHA256)
            self.assertEqual(document["schema"], "vgt.gedefense.release-key-derivation.v1")
        self.assertEqual(first["ed25519"], second["ed25519"])

    def test_index_and_passphrase_change_the_key(self) -> None:
        index_zero, _ = derive_document()
        index_one, _ = derive_document(["--key-index", "1"])
        self.assertNotEqual(index_zero["ed25519"]["public_key_hex"], index_one["ed25519"]["public_key_hex"])
        other, _ = derive_document(env_extra={"VGT_RELEASE_MASTER_PASSPHRASE": PASSPHRASE + "-other"})
        self.assertNotEqual(index_zero["ed25519"]["public_key_hex"], other["ed25519"]["public_key_hex"])

    def test_stdin_master_matches_environment_master(self) -> None:
        result = run_cli(["derive-release-key", "--passphrase-stdin"], stdin=PASSPHRASE.encode("utf-8") + b"\n", env_extra={})
        self.assertEqual(result.returncode, 0, result.stderr)
        document = json.loads(result.stdout)
        self.assertEqual(document["ed25519"]["public_key_hex"], ED25519_PUBLIC)

    def test_missing_master_is_refused(self) -> None:
        result = run_cli(["derive-release-key"], env_extra={})
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, b"")
        self.assertIn(b"master", result.stderr)

    def test_seed_file_encodings_match(self) -> None:
        seed = bytes(range(1, 33))
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            raw = directory / "raw.seed"
            raw.write_bytes(seed)
            os.chmod(raw, 0o600)
            hex_file = directory / "hex.seed"
            hex_file.write_text(seed.hex() + "\n", encoding="ascii")
            os.chmod(hex_file, 0o600)
            base64_file = directory / "b64.seed"
            base64_file.write_text(base64.b64encode(seed).decode("ascii"), encoding="ascii")
            os.chmod(base64_file, 0o600)
            publics = []
            for path in (raw, hex_file, base64_file):
                result = run_cli(["derive-release-key", "--master-seed-file", str(path)], env_extra={})
                self.assertEqual(result.returncode, 0, result.stderr)
                publics.append(json.loads(result.stdout)["ed25519"]["public_key_hex"])
            self.assertEqual(len(set(publics)), 1)
            os.chmod(raw, 0o644)
            insecure = run_cli(["derive-release-key", "--master-seed-file", str(raw)], env_extra={})
            self.assertEqual(insecure.returncode, 1)

    def test_out_private_files_are_signer_compatible(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            out_private = Path(temporary) / "private"
            document, result = derive_document(["--out-private", str(out_private)])
            self.assertEqual(document["private_files"], ["ed25519-private.key", "mldsa87.seed"])
            ed_private = out_private / "ed25519-private.key"
            ml_seed = out_private / "mldsa87.seed"
            self.assertEqual(ed_private.stat().st_size, 64)
            self.assertEqual(ml_seed.stat().st_size, 32)
            self.assertEqual(stat.S_IMODE(ed_private.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(ml_seed.stat().st_mode), 0o600)
            stdout = result.stdout.decode("utf-8", errors="replace")
            for private_path in (ed_private, ml_seed):
                secret = private_path.read_bytes()
                self.assertNotIn(secret.hex(), stdout)
                self.assertNotIn(secret.decode("latin-1"), stdout)
            self.assertNotIn("private_key", stdout)
            # Overwrite requires --force; with --force it succeeds.
            refused = run_cli(
                ["derive-release-key", "--out-private", str(out_private)],
                env_extra={"VGT_RELEASE_MASTER_PASSPHRASE": PASSPHRASE},
            )
            self.assertEqual(refused.returncode, 1)
            forced = run_cli(
                ["derive-release-key", "--out-private", str(out_private), "--force"],
                env_extra={"VGT_RELEASE_MASTER_PASSPHRASE": PASSPHRASE},
            )
            self.assertEqual(forced.returncode, 0, forced.stderr)

    def test_out_public_writes_only_public_material(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            out_public = Path(temporary) / "public"
            document, result = derive_document(["--out-public", str(out_public)])
            self.assertEqual(document["public_files"], ["ed25519-public.key"])
            public = out_public / "ed25519-public.key"
            self.assertEqual(public.read_bytes().hex(), ED25519_PUBLIC)
            self.assertEqual(stat.S_IMODE(public.stat().st_mode), 0o644)
            self.assertIn("Go vgt-release-sign", result.stdout.decode("utf-8"))

    def test_emit_pin_is_one_public_line(self) -> None:
        result = run_cli(["derive-release-key", "--emit-pin"], env_extra={"VGT_RELEASE_MASTER_PASSPHRASE": PASSPHRASE})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.decode("utf-8"), f"RELEASE_SIGNING_PUBLIC_KEY={ED25519_PUBLIC}\n")


if __name__ == "__main__":
    unittest.main(verbosity=2)
