#!/usr/bin/env python3
"""Download, SHA-256 verify, and install pinned multi-platform CI and build binaries."""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import os
import platform
import shutil
import stat
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path


@dataclasses.dataclass(frozen=True)
class ToolSpec:
    name: str
    version: str
    url: str
    sha256: str
    member_suffix: str | None


WASM_BINDGEN_VERSION = "0.2.130"

WASM_BINDGEN_TARGETS: dict[str, ToolSpec] = {
    "x86_64-unknown-linux-musl": ToolSpec(
        name="wasm-bindgen",
        version=WASM_BINDGEN_VERSION,
        url=f"https://github.com/wasm-bindgen/wasm-bindgen/releases/download/{WASM_BINDGEN_VERSION}/wasm-bindgen-{WASM_BINDGEN_VERSION}-x86_64-unknown-linux-musl.tar.gz",
        sha256="9687f3bb551b9f66f37ed32a40d7913a00f7962db653054e56857bc306c3227f",
        member_suffix="/wasm-bindgen",
    ),
    "aarch64-unknown-linux-musl": ToolSpec(
        name="wasm-bindgen",
        version=WASM_BINDGEN_VERSION,
        url=f"https://github.com/wasm-bindgen/wasm-bindgen/releases/download/{WASM_BINDGEN_VERSION}/wasm-bindgen-{WASM_BINDGEN_VERSION}-aarch64-unknown-linux-musl.tar.gz",
        sha256="99ffc93ce80081b91632e2b539b782821a8f3439ab0fddc645287462b2f55d3d",
        member_suffix="/wasm-bindgen",
    ),
    "aarch64-apple-darwin": ToolSpec(
        name="wasm-bindgen",
        version=WASM_BINDGEN_VERSION,
        url=f"https://github.com/wasm-bindgen/wasm-bindgen/releases/download/{WASM_BINDGEN_VERSION}/wasm-bindgen-{WASM_BINDGEN_VERSION}-aarch64-apple-darwin.tar.gz",
        sha256="b90ddb9357f584b1af897d58ad77e4cce2b48fc17e2a967bc249a87f72809444",
        member_suffix="/wasm-bindgen",
    ),
    "x86_64-apple-darwin": ToolSpec(
        name="wasm-bindgen",
        version=WASM_BINDGEN_VERSION,
        url=f"https://github.com/wasm-bindgen/wasm-bindgen/releases/download/{WASM_BINDGEN_VERSION}/wasm-bindgen-{WASM_BINDGEN_VERSION}-x86_64-apple-darwin.tar.gz",
        sha256="eb209c115b7cb95832423c1aa3f4d06d6c53f63ef74fc4b6fb79ef0b2eea5f10",
        member_suffix="/wasm-bindgen",
    ),
}

TOOLS: dict[str, ToolSpec] = {
    "cargo-deny": ToolSpec(
        name="cargo-deny",
        version="0.22.3",
        url="https://github.com/EmbarkStudios/cargo-deny/releases/download/0.22.3/cargo-deny-0.22.3-x86_64-unknown-linux-musl.tar.gz",
        sha256="f035cdae94653ba549241b4ef9e442b35649e9f7f5c1ee462381571763a9ff8c",
        member_suffix="/cargo-deny",
    ),
    "osv-scanner": ToolSpec(
        name="osv-scanner",
        version="2.7.1",
        url="https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_linux_amd64",
        sha256="fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8",
        member_suffix=None,
    ),
    "wasm-bindgen": WASM_BINDGEN_TARGETS["x86_64-unknown-linux-musl"],
}


def detect_host_target(
    system: str | None = None,
    machine: str | None = None,
) -> str:
    sys_name = (system or platform.system()).lower()
    arch = (machine or platform.machine()).lower()
    if arch in ("x86_64", "amd64"):
        norm_arch = "x86_64"
    elif arch in ("aarch64", "arm64"):
        norm_arch = "aarch64"
    else:
        raise ValueError(f"Unsupported host architecture: {arch!r}")

    if sys_name == "linux":
        return f"{norm_arch}-unknown-linux-musl"
    if sys_name == "darwin":
        return f"{norm_arch}-apple-darwin"
    raise ValueError(f"Unsupported host operating system: {sys_name!r}")


def resolve_tool_spec(name: str, target: str | None = None) -> ToolSpec:
    if name == "wasm-bindgen":
        resolved_target = target or detect_host_target()
        if resolved_target not in WASM_BINDGEN_TARGETS:
            raise ValueError(
                f"No pinned wasm-bindgen binary for target {resolved_target!r}; "
                f"supported: {', '.join(sorted(WASM_BINDGEN_TARGETS))}"
            )
        return WASM_BINDGEN_TARGETS[resolved_target]
    if name not in TOOLS:
        raise ValueError(f"Unknown pinned tool: {name!r}")
    return TOOLS[name]


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_sha256(path: Path, expected: str) -> None:
    actual = sha256_file(path)
    if actual != expected:
        raise ValueError(
            f"SHA-256 mismatch for {path.name}: expected {expected}, got {actual}"
        )


def install_raw_binary(src: Path, dest: Path) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=dest.parent, prefix=f".{dest.name}.", delete=False
        ) as out:
            tmp_path = Path(out.name)
            with src.open("rb") as handle:
                shutil.copyfileobj(handle, out)
        tmp_path.chmod(0o755)
        os.replace(tmp_path, dest)
        tmp_path = None
    finally:
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
    return dest


def extract_binary(archive_path: Path, member_suffix: str, dest: Path) -> Path:
    with tarfile.open(archive_path, "r:gz") as archive:
        matches = [
            member
            for member in archive.getmembers()
            if member.isfile()
            and (
                member.name == member_suffix.lstrip("/")
                or member.name.endswith(member_suffix)
            )
        ]
        if len(matches) != 1:
            raise ValueError(
                f"Expected exactly 1 binary matching {member_suffix!r}, found {len(matches)}"
            )
        extracted = archive.extractfile(matches[0])
        if extracted is None:
            raise ValueError(f"Unable to read archive member {matches[0].name!r}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                dir=dest.parent, prefix=f".{dest.name}.", delete=False
            ) as out:
                tmp_path = Path(out.name)
                shutil.copyfileobj(extracted, out)
            tmp_path.chmod(0o755)
            os.replace(tmp_path, dest)
            tmp_path = None
        finally:
            if tmp_path is not None and tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
    return dest


def install_tool(spec: ToolSpec, dest_dir: Path) -> Path:
    with tempfile.TemporaryDirectory(prefix=f"spookbox-{spec.name}-") as tmp:
        download_path = Path(tmp) / f"{spec.name}-{spec.version}"
        urllib.request.urlretrieve(spec.url, download_path)
        verify_sha256(download_path, spec.sha256)
        if spec.member_suffix is None:
            return install_raw_binary(download_path, dest_dir / spec.name)
        return extract_binary(download_path, spec.member_suffix, dest_dir / spec.name)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dest",
        type=Path,
        default=Path(os.environ.get("HOME", ".")) / ".local" / "bin",
        help="Destination directory for installed binaries.",
    )
    parser.add_argument(
        "--target",
        default=None,
        help="Optional target triple override for multi-platform tools (e.g. aarch64-apple-darwin).",
    )
    parser.add_argument(
        "tools",
        nargs="+",
        choices=sorted(TOOLS.keys()),
        help="Pinned tool names to install.",
    )
    args = parser.parse_args(argv)
    for name in args.tools:
        spec = resolve_tool_spec(name, target=args.target)
        installed = install_tool(spec, args.dest)
        print(f"Installed {name} {spec.version} -> {installed}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
