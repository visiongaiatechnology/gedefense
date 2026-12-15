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
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import vgt_release_security as security  # noqa: E402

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


class ReleaseToolProvenanceAndPqcGateTests(unittest.TestCase):
    def _init_clean_repo(self, directory: Path) -> Path:
        repo = directory / "repo"
        (repo / "control").mkdir(parents=True)
        (repo / "gateway").mkdir(parents=True)
        (repo / "rust").mkdir(parents=True)
        (repo / "VERSION").write_text("6.4.3\n", encoding="utf-8")
        (repo / "TOOLCHAINS.lock").write_text(
            "Go release validation = 1.27.4\nNode.js syntax validation = 22.16.0\n"
            "Rust stable = 1.97.1\nRust eBPF nightly = nightly-2026-07-16\nbpf-linker = 0.10.3\n",
            encoding="utf-8",
        )
        (repo / "Makefile").write_text("all:\n\t@true\n", encoding="utf-8")
        (repo / "control" / "go.mod").write_text("module example/control\n\ngo 1.27\n", encoding="utf-8")
        (repo / "gateway" / "go.mod").write_text("module example/gateway\n\ngo 1.27\n", encoding="utf-8")
        (repo / "rust" / "Cargo.lock").write_text("", encoding="utf-8")
        for args in (
            ["git", "-C", str(repo), "init", "-q"],
            ["git", "-C", str(repo), "config", "user.email", "release-test@example.invalid"],
            ["git", "-C", str(repo), "config", "user.name", "Release Test"],
            ["git", "-C", str(repo), "add", "-A"],
            ["git", "-C", str(repo), "commit", "-q", "-m", "clean baseline"],
        ):
            subprocess.run(args, check=True, capture_output=True)
        return repo

    def test_untracked_go_file_fails_provenance_and_signing_gates(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            temp = Path(temporary)
            repo = self._init_clean_repo(temp)
            keys = temp / "keys"
            self.assertEqual(run_cli(["keygen", "--out", str(keys)]).returncode, 0)
            artifacts = temp / "artifacts"
            artifacts.mkdir()
            for name in ("gedefense-control", "gedefense-core", "gedefense-ebpf", "sbom.spdx.json", "build-provenance.json"):
                (artifacts / name).write_text(f"fixture:{name}\n", encoding="utf-8")

            # Clean tree succeeds
            self.assertEqual(run_cli(["gate-tree", "--repo", str(repo), "--require-clean"]).returncode, 0)
            manifest_out = temp / "manifest.json"
            index_out = temp / "index.json"
            sign_env = {"RELEASE_SIGNING_PRIVATE_KEY": str(keys / "release-private.key"), "SOURCE_DATE_EPOCH": "1785110400"}
            res = run_cli(["sign-go-manifest", "--repo", str(repo), "--artifact-dir", str(artifacts), "--out", str(manifest_out)], env_extra=sign_env)
            self.assertEqual(res.returncode, 0, res.stderr)
            res = run_cli(["sign-index", "--repo", str(repo), "--artifacts-dir", str(artifacts), "--out", str(index_out)], env_extra=sign_env)
            self.assertEqual(res.returncode, 0, res.stderr)

            # Closed legacy verify window rejects Ed25519-only manifest & index
            res_closed_m = run_cli(
                ["verify-manifest", "--manifest", str(manifest_out), "--pubkey", str(keys / "release-public.key"), "--expected-version", "6.4.3", "--artifact-dir", str(artifacts)],
                env_extra={"GEDEFENSE_PQC_LEGACY_VERIFY": "0"},
            )
            self.assertNotEqual(res_closed_m.returncode, 0)
            res_closed_i = run_cli(
                ["verify-index", "--index", str(index_out), "--pubkey", str(keys / "release-public.key"), "--expected-version", "6.4.3"],
                env_extra={"GEDEFENSE_PQC_LEGACY_VERIFY": "0"},
            )
            self.assertNotEqual(res_closed_i.returncode, 0)

            # Inject untracked Go file -> clean-tree & signing gates must fail closed (FIND-007)
            (repo / "control" / "untracked_rogue.go").write_text("package main\nfunc rogue() {}\n", encoding="utf-8")
            self.assertNotEqual(run_cli(["gate-tree", "--repo", str(repo), "--require-clean"]).returncode, 0)
            self.assertNotEqual(run_cli(["sign-go-manifest", "--repo", str(repo), "--artifact-dir", str(artifacts), "--out", str(temp / "m2.json")], env_extra=sign_env).returncode, 0)
            self.assertNotEqual(run_cli(["sign-index", "--repo", str(repo), "--artifacts-dir", str(artifacts), "--out", str(temp / "i2.json")], env_extra=sign_env).returncode, 0)
            self.assertNotEqual(run_cli(["pack-source", "--repo", str(repo), "--out-dir", str(temp / "src-out")]).returncode, 0)

            # A signed index with tree_clean=false must also be rejected by verify-index
            key = security.load_release_private_key(keys / "release-private.key")
            dirty_index = security.build_release_index(
                version="6.4.3",
                channel="stable",
                commit=security.git_commit(repo),
                tree_clean=False,
                epoch=1785110400,
                key=key,
                artifacts=[{"name": "gedefense-control", "sha256": security.sha256_file(artifacts / "gedefense-control"), "size": (artifacts / "gedefense-control").stat().st_size, "role": "binary"}],
            )
            dirty_path = temp / "dirty-index.json"
            dirty_path.write_bytes(security.sign_release_index(dirty_index, key))
            res_dirty_verify = run_cli(["verify-index", "--index", str(dirty_path), "--pubkey", str(keys / "release-public.key"), "--expected-version", "6.4.3"])
            self.assertNotEqual(res_dirty_verify.returncode, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
