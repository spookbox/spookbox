#!/usr/bin/env python3
"""Build spookbox-protocol-wasm to wasm32-unknown-unknown and run wasm-bindgen --target web."""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

EXPECTED_WASM_BINDGEN_VERSION = "0.2.130"


def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def check_wasm_bindgen_version(binary: str = "wasm-bindgen") -> str:
    result = subprocess.run(
        [binary, "--version"],
        check=True,
        capture_output=True,
        text=True,
    )
    output = result.stdout.strip()
    if EXPECTED_WASM_BINDGEN_VERSION not in output:
        raise RuntimeError(
            f"Expected wasm-bindgen {EXPECTED_WASM_BINDGEN_VERSION}, found: {output}"
        )
    return output


def build_protocol_wasm(root: Path | None = None) -> Path:
    workspace = root or repo_root()
    check_wasm_bindgen_version()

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
            "wasm-bindgen",
            "--target",
            "web",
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
