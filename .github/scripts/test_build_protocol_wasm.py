"""Unit tests for scripts/build_protocol_wasm.py wasm-bindgen resolution."""

from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
SCRIPT_PATH = REPO_ROOT / "scripts" / "build_protocol_wasm.py"


def load_build_module():
    spec = importlib.util.spec_from_file_location("build_protocol_wasm", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["build_protocol_wasm"] = module
    spec.loader.exec_module(module)
    return module


class BuildProtocolWasmTests(unittest.TestCase):
    def setUp(self) -> None:
        self.mod = load_build_module()

    def test_prefers_matching_wasm_bindgen_on_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            with (
                mock.patch.object(
                    self.mod.shutil, "which", return_value="/usr/local/bin/wasm-bindgen"
                ),
                mock.patch.object(
                    self.mod,
                    "probe_wasm_bindgen_version",
                    return_value=f"wasm-bindgen {self.mod.EXPECTED_WASM_BINDGEN_VERSION}",
                ),
            ):
                resolved = self.mod.resolve_wasm_bindgen(workspace)
                self.assertEqual(resolved, "/usr/local/bin/wasm-bindgen")

    def test_falls_back_to_cached_binary_when_path_missing_or_mismatched(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            cached = self.mod.cached_wasm_bindgen_path(workspace)
            cached.parent.mkdir(parents=True, exist_ok=True)
            cached.write_bytes(b"fake-binary")

            def fake_probe(binary: str | Path) -> str | None:
                if Path(binary) == cached:
                    return f"wasm-bindgen {self.mod.EXPECTED_WASM_BINDGEN_VERSION}"
                return None

            with (
                mock.patch.object(
                    self.mod.shutil, "which", return_value="/opt/old/wasm-bindgen"
                ),
                mock.patch.object(
                    self.mod, "probe_wasm_bindgen_version", side_effect=fake_probe
                ),
            ):
                resolved = self.mod.resolve_wasm_bindgen(workspace)
                self.assertEqual(resolved, str(cached))

    def test_auto_installs_into_target_tools_cache_when_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            cached = self.mod.cached_wasm_bindgen_path(workspace)
            fake_installer = mock.MagicMock()
            fake_spec = mock.MagicMock()
            fake_installer.resolve_tool_spec.return_value = fake_spec

            def fake_install(_spec, dest_dir: Path) -> Path:
                dest_dir.mkdir(parents=True, exist_ok=True)
                target = dest_dir / "wasm-bindgen"
                target.write_bytes(b"installed")
                return target

            fake_installer.install_tool.side_effect = fake_install

            with (
                mock.patch.object(self.mod.shutil, "which", return_value=None),
                mock.patch.object(
                    self.mod, "_load_install_ci_tools", return_value=fake_installer
                ),
                mock.patch.object(
                    self.mod,
                    "check_wasm_bindgen_version",
                    return_value=f"wasm-bindgen {self.mod.EXPECTED_WASM_BINDGEN_VERSION}",
                ),
            ):
                resolved = self.mod.resolve_wasm_bindgen(workspace)
                self.assertEqual(resolved, str(cached))
                fake_installer.resolve_tool_spec.assert_called_once_with("wasm-bindgen")
                fake_installer.install_tool.assert_called_once_with(
                    fake_spec, cached.parent
                )

    def test_auto_install_error_includes_manual_cargo_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            with (
                mock.patch.object(self.mod.shutil, "which", return_value=None),
                mock.patch.object(
                    self.mod,
                    "_load_install_ci_tools",
                    side_effect=RuntimeError("network unreachable"),
                ),
            ):
                with self.assertRaises(RuntimeError) as ctx:
                    self.mod.resolve_wasm_bindgen(workspace)
                self.assertIn("cargo install --locked wasm-bindgen-cli", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
