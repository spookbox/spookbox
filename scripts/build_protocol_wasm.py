#!/usr/bin/env python3
"""Build spookbox-protocol-wasm to wasm32-unknown-unknown and run wasm-bindgen --target web."""

from __future__ import annotations

import importlib.util
import shutil
import subprocess
import sys
from pathlib import Path

EXPECTED_WASM_BINDGEN_VERSION = "0.2.130"


def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def probe_wasm_bindgen_version(binary: str | Path) -> str | None:
    try:
        result = subprocess.run(
            [str(binary), "--version"],
            check=True,
            capture_output=True,
            text=True,
        )
    except (FileNotFoundError, OSError, subprocess.CalledProcessError):
        return None
    output = result.stdout.strip()
    if EXPECTED_WASM_BINDGEN_VERSION in output:
        return output
    return None


def check_wasm_bindgen_version(binary: str | Path = "wasm-bindgen") -> str:
    output = probe_wasm_bindgen_version(binary)
    if output is None:
        raise RuntimeError(
            f"Expected wasm-bindgen {EXPECTED_WASM_BINDGEN_VERSION} at {binary}"
        )
    return output


def _load_install_ci_tools(workspace: Path):
    script_path = workspace / ".github" / "scripts" / "install_ci_tools.py"
    spec = importlib.util.spec_from_file_location("install_ci_tools", script_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load installer module from {script_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules["install_ci_tools"] = module
    spec.loader.exec_module(module)
    return module


def cached_wasm_bindgen_path(workspace: Path) -> Path:
    return (
        workspace
        / "target"
        / ".tools"
        / f"wasm-bindgen-{EXPECTED_WASM_BINDGEN_VERSION}"
        / "wasm-bindgen"
    )


def resolve_wasm_bindgen(workspace: Path) -> str:
    """Resolve pinned wasm-bindgen 0.2.130 from PATH, target/.tools cache, or auto-install."""
    path_bin = shutil.which("wasm-bindgen")
    if path_bin is not None and probe_wasm_bindgen_version(path_bin) is not None:
        return path_bin

    cached = cached_wasm_bindgen_path(workspace)
    if cached.is_file() and probe_wasm_bindgen_version(cached) is not None:
        return str(cached)

    try:
        installer = _load_install_ci_tools(workspace)
        tool_spec = installer.resolve_tool_spec("wasm-bindgen")
        installed = installer.install_tool(tool_spec, cached.parent)
        check_wasm_bindgen_version(installed)
    except Exception as exc:
        raise RuntimeError(
            f"Unable to auto-install wasm-bindgen {EXPECTED_WASM_BINDGEN_VERSION}: {exc}. "
            f"Install it manually via: cargo install --locked wasm-bindgen-cli --version {EXPECTED_WASM_BINDGEN_VERSION}"
        ) from exc
    print(
        f"Auto-cached SHA-256 verified wasm-bindgen {EXPECTED_WASM_BINDGEN_VERSION} -> {installed}",
        file=sys.stderr,
    )
    return str(installed)


def build_protocol_wasm(root: Path | None = None) -> Path:
    workspace = root or repo_root()
    wasm_bindgen_bin = resolve_wasm_bindgen(workspace)

    subprocess.run(
        [
            "cargo",
            "build",
            "-p",
            "spookbox-protocol-wasm",
            "--target",
            "wasm32-unknown-unknown",
            "--release",
            "--locked",
        ],
        cwd=workspace,
        check=True,
    )

    wasm_input = (
        workspace
        / "target"
        / "wasm32-unknown-unknown"
        / "release"
        / "spookbox_protocol_wasm.wasm"
    )
    gen_dir = workspace / "apps" / "web" / "src" / "generated" / "protocol"
    public_wasm_dir = workspace / "apps" / "web" / "public" / "wasm"
    gen_dir.mkdir(parents=True, exist_ok=True)
    public_wasm_dir.mkdir(parents=True, exist_ok=True)

    subprocess.run(
        [
            wasm_bindgen_bin,
            "--target",
            "web",
            "--omit-default-module-path",
            "--out-dir",
            str(gen_dir),
            "--out-name",
            "spookbox_protocol",
            str(wasm_input),
        ],
        cwd=workspace,
        check=True,
    )

    generated_wasm = gen_dir / "spookbox_protocol_bg.wasm"
    static_wasm = public_wasm_dir / "spookbox-protocol.wasm"
    shutil.copy2(generated_wasm, static_wasm)
    return static_wasm


if __name__ == "__main__":
    try:
        out = build_protocol_wasm()
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)
    print(f"Built static WASM artifact: {out}")
