#!/usr/bin/env python3
"""Download, SHA-256 verify, and install pinned Linux x86_64 CI binaries."""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import os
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
    member_suffix: str


TOOLS: dict[str, ToolSpec] = {
    "cargo-deny": ToolSpec(
        name="cargo-deny",
        version="0.22.3",
        url="https://github.com/EmbarkStudios/cargo-deny/releases/download/0.22.3/cargo-deny-0.22.3-x86_64-unknown-linux-musl.tar.gz",
        sha256="f035cdae94653ba549241b4ef9e442b35649e9f7f5c1ee462381571763a9ff8c",
        member_suffix="/cargo-deny",
    ),
    "wasm-bindgen": ToolSpec(
        name="wasm-bindgen",
        version="0.2.130",
        url="https://github.com/wasm-bindgen/wasm-bindgen/releases/download/0.2.130/wasm-bindgen-0.2.130-x86_64-unknown-linux-musl.tar.gz",
        sha256="9687f3bb551b9f66f37ed32a40d7913a00f7962db653054e56857bc306c3227f",
        member_suffix="/wasm-bindgen",
    ),
}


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
        with dest.open("wb") as out:
            shutil.copyfileobj(extracted, out)
    dest.chmod(
        dest.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH
    )
    return dest


def install_tool(spec: ToolSpec, dest_dir: Path) -> Path:
    with tempfile.TemporaryDirectory(prefix=f"spookbox-{spec.name}-") as tmp:
        archive_path = Path(tmp) / f"{spec.name}-{spec.version}.tar.gz"
        urllib.request.urlretrieve(spec.url, archive_path)
        verify_sha256(archive_path, spec.sha256)
        return extract_binary(archive_path, spec.member_suffix, dest_dir / spec.name)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dest",
        type=Path,
        default=Path(os.environ.get("HOME", ".")) / ".local" / "bin",
        help="Destination directory for installed binaries.",
    )
    parser.add_argument(
        "tools",
        nargs="+",
        choices=sorted(TOOLS.keys()),
        help="Pinned tool names to install.",
    )
    args = parser.parse_args(argv)
    for name in args.tools:
        installed = install_tool(TOOLS[name], args.dest)
        print(f"Installed {name} {TOOLS[name].version} -> {installed}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
