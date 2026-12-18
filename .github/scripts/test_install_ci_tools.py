"""Unit tests for .github/scripts/install_ci_tools.py."""

from __future__ import annotations

import hashlib
import io
import stat
import tarfile
import tempfile
import unittest
from pathlib import Path

import install_ci_tools


class InstallCiToolsTests(unittest.TestCase):
    def test_verify_sha256_accepts_matching_digest_and_rejects_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "sample.bin"
            payload = b"spookbox-pinned-tool"
            sample.write_bytes(payload)
            expected = hashlib.sha256(payload).hexdigest()

            install_ci_tools.verify_sha256(sample, expected)
            with self.assertRaises(ValueError):
                install_ci_tools.verify_sha256(sample, "0" * 64)

    def test_extract_binary_writes_executable_and_rejects_missing_member(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            archive_path = tmp_path / "tool.tar.gz"
            content = b"#!/bin/sh\necho ok\n"
            with tarfile.open(archive_path, "w:gz") as tar:
                info = tarfile.TarInfo(name="pkg-1.0/mytool")
                info.size = len(content)
                tar.addfile(info, io.BytesIO(content))

            dest = tmp_path / "bin" / "mytool"
            extracted = install_ci_tools.extract_binary(archive_path, "/mytool", dest)
            self.assertEqual(extracted, dest)
            self.assertEqual(dest.read_bytes(), content)
            self.assertTrue(bool(dest.stat().st_mode & stat.S_IXUSR))

            with self.assertRaises(ValueError):
                install_ci_tools.extract_binary(
                    archive_path, "/nonexistent", tmp_path / "bin" / "missing"
                )

    def test_install_raw_binary_sets_executable_bit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            src = tmp_path / "downloaded-bin"
            payload = b"#!/bin/sh\necho raw\n"
            src.write_bytes(payload)

            dest = tmp_path / "bin" / "rawtool"
            installed = install_ci_tools.install_raw_binary(src, dest)
            self.assertEqual(installed, dest)
            self.assertEqual(dest.read_bytes(), payload)
            self.assertTrue(bool(dest.stat().st_mode & stat.S_IXUSR))

    def test_pinned_tool_specs_have_valid_sha256_hex(self) -> None:
        for name, spec in install_ci_tools.TOOLS.items():
            self.assertEqual(spec.name, name)
            self.assertEqual(len(spec.sha256), 64)
            int(spec.sha256, 16)
            self.assertTrue(spec.url.startswith("https://github.com/"))


if __name__ == "__main__":
    unittest.main()
