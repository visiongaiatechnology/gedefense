import importlib.machinery
import importlib.util
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock


SCRIPT_PATH = Path(__file__).resolve().parents[2] / "packaging" / "scripts" / "gedefense-access-secret-copy"


def load_secret_copy_module():
    loader = importlib.machinery.SourceFileLoader("gedefense_access_secret_copy", str(SCRIPT_PATH))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


class AccessSecretCopySecurityTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = load_secret_copy_module()

    def test_script_has_no_path_based_chown_or_chmod(self) -> None:
        text = SCRIPT_PATH.read_text(encoding="utf-8")
        self.assertNotIn("os.chown(", text)
        self.assertNotIn("os.chmod(", text)
        self.assertIn("os.fchown(", text)
        self.assertIn("os.fchmod(", text)
        self.assertIn("O_NOFOLLOW", text)

    @unittest.skipUnless(os.name == "posix", "POSIX FD/symlink semantics required")
    def test_copy_uses_fchown_fchmod_and_survives_symlink_race(self) -> None:
        uid = os.getuid()
        gid = os.getgid()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src_dir = root / "src"
            dst_dir = root / "dst"
            src_dir.mkdir(mode=0o750)
            dst_dir.mkdir(mode=0o750)
            src_file = src_dir / "dashboard.token"
            src_file.write_bytes(b"s" * 43 + b"\n")
            os.chmod(src_file, 0o600)

            victim = root / "victim-shadow"
            victim.write_text("root:x:0:0::/root:/bin/bash\n", encoding="utf-8")
            os.chmod(victim, 0o600)
            victim_before = victim.stat()

            dst_file = dst_dir / "backend-token"

            def swap_temp_with_symlink(directory: str, temp_name: str) -> None:
                temp_path = Path(directory) / temp_name
                temp_path.unlink()
                os.symlink(victim, temp_path)

            with (
                mock.patch("os.chown", side_effect=AssertionError("path os.chown must never be called")),
                mock.patch("os.chmod", side_effect=AssertionError("path os.chmod must never be called")),
                mock.patch("os.fchown", wraps=os.fchown) as fchown_spy,
                mock.patch("os.fchmod", wraps=os.fchmod) as fchmod_spy,
            ):
                with self.assertRaises(self.mod.SecretCopyError):
                    self.mod.copy_secret(
                        str(src_file),
                        str(dst_file),
                        target_uid=uid,
                        target_gid=gid,
                        allowed_source_owners={uid},
                        require_root_dest_dir=False,
                        before_replace_hook=swap_temp_with_symlink,
                    )
                self.assertGreaterEqual(fchown_spy.call_count, 1)
                self.assertGreaterEqual(fchmod_spy.call_count, 1)

            victim_after = victim.stat()
            self.assertEqual(victim_after.st_uid, victim_before.st_uid)
            self.assertEqual(victim_after.st_mode, victim_before.st_mode)
            self.assertEqual(victim.read_text(encoding="utf-8"), "root:x:0:0::/root:/bin/bash\n")
            self.assertFalse(dst_file.exists())

    @unittest.skipUnless(os.name == "posix", "POSIX symlink/root checks required")
    def test_rejects_non_root_dest_dir_and_symlink_paths(self) -> None:
        uid = os.getuid()
        gid = os.getgid()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src_dir = root / "src"
            dst_dir = root / "dst"
            src_dir.mkdir(mode=0o750)
            dst_dir.mkdir(mode=0o750)
            src_file = src_dir / "dashboard.token"
            src_file.write_bytes(b"t" * 44)
            os.chmod(src_file, 0o600)

            if uid != 0:
                with self.assertRaisesRegex(self.mod.SecretCopyError, "owned by root"):
                    self.mod.copy_secret(
                        str(src_file),
                        str(dst_dir / "backend-token"),
                        target_uid=uid,
                        target_gid=gid,
                        allowed_source_owners={uid},
                        require_root_dest_dir=True,
                    )

            # Symlink source file must be rejected.
            src_link = src_dir / "link.token"
            os.symlink(src_file, src_link)
            with self.assertRaises(self.mod.SecretCopyError):
                self.mod.copy_secret(
                    str(src_link),
                    str(dst_dir / "backend-token"),
                    target_uid=uid,
                    target_gid=gid,
                    allowed_source_owners={uid},
                    require_root_dest_dir=False,
                )

            # Symlink destination directory must be rejected.
            dst_link = root / "dst-link"
            os.symlink(dst_dir, dst_link)
            with self.assertRaises(self.mod.SecretCopyError):
                self.mod.copy_secret(
                    str(src_file),
                    str(dst_link / "backend-token"),
                    target_uid=uid,
                    target_gid=gid,
                    allowed_source_owners={uid},
                    require_root_dest_dir=False,
                )

            # Clean copy succeeds and leaves mode 0600 regular file.
            out = dst_dir / "backend-token"
            self.mod.copy_secret(
                str(src_file),
                str(out),
                target_uid=uid,
                target_gid=gid,
                allowed_source_owners={uid},
                require_root_dest_dir=False,
            )
            self.assertEqual(out.read_bytes(), b"t" * 44)
            self.assertEqual(out.stat().st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
