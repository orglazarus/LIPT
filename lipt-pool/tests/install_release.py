# SPDX-License-Identifier: MPL-2.0
"""Verify release staging without modifying host services."""
from importlib.util import module_from_spec, spec_from_file_location
import hashlib
from pathlib import Path
import tempfile
import unittest

root = Path(__file__).resolve().parents[1]
spec = spec_from_file_location("install_server", root / "install-server.py")
installer = module_from_spec(spec)
spec.loader.exec_module(installer)


class InstallRelease(unittest.TestCase):
    def test_authenticated_archive_and_repeat(self):
        archive = next((root / "dist").glob("LIPT-pool-*-linux-amd64.tar.gz"))
        expected = hashlib.sha256(archive.read_bytes()).hexdigest()
        with tempfile.TemporaryDirectory() as temp:
            top = Path(temp)
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                installer.verified_copy(archive, top / "rejected.tgz", "0" * 64)
            installer.verified_copy(archive, top / "verified.tgz", expected)
            staged, runtime = top / "stage", top / "installed"
            installer.unpack(top / "verified.tgz", staged)
            installer.install_runtime(staged, runtime)
            original = (runtime / "lipt").stat().st_ino
            installer.unpack(top / "verified.tgz", staged)
            installer.install_runtime(staged, runtime)
            self.assertEqual(original, (runtime / "lipt").stat().st_ino)
            self.assertTrue((runtime / "pkg/usr/lib/x86_64-linux-gnu/libslirp.so.0").is_file())
            (runtime / "runner.py").write_text("# previous release")
            with self.assertRaisesRegex(ValueError, "different contents"):
                installer.install_runtime(staged, runtime)
            self.assertEqual((runtime / "runner.py").read_text(), "# previous release")


if __name__ == "__main__":
    unittest.main()
