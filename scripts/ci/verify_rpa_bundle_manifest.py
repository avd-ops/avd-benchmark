#!/usr/bin/env python3
"""Verify out/rpa-bundle against an externally anchored manifest.sha256.json digest."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
from pathlib import Path

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
EXPECTED_SCHEMA = "avd-benchmark-rpa-manifest/v1"
MANIFEST_NAME = "manifest.sha256.json"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def is_regular_non_symlink(path: Path) -> bool:
    st = os.lstat(path)
    return stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode)


def validate_rel_path(rel: object) -> str:
    if not isinstance(rel, str) or not rel:
        raise ValueError(f"Invalid manifest entry path: {rel!r}")
    if "\\" in rel or ":" in rel or rel.startswith(("/", "~")):
        raise ValueError(f"Forbidden path syntax in manifest entry: {rel!r}")
    if "\x00" in rel:
        raise ValueError(f"NUL byte in manifest entry: {rel!r}")
    parts = rel.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError(f"Invalid path segment in manifest entry: {rel!r}")
    if rel == MANIFEST_NAME:
        raise ValueError(f"Manifest must not list itself: {rel!r}")
    return rel


def verify_bundle(bundle_dir: Path, expected_manifest_sha256: str) -> int:
    expected = expected_manifest_sha256.strip().lower()
    if not HEX64_RE.fullmatch(expected):
        raise ValueError(
            "expected manifest SHA-256 must be exactly 64 lowercase hex characters."
        )

    if not bundle_dir.exists() or os.path.islink(bundle_dir) or not bundle_dir.is_dir():
        raise ValueError(
            f"Bundle directory must be a real non-symlink directory: {bundle_dir}"
        )

    bundle_root = bundle_dir.resolve(strict=True)
    manifest_path = bundle_dir / MANIFEST_NAME
    if not manifest_path.exists() or not is_regular_non_symlink(manifest_path):
        raise ValueError(f"Missing or non-regular manifest file: {manifest_path}")
    if not manifest_path.resolve(strict=True).is_relative_to(bundle_root):
        raise ValueError("Manifest path escapes bundle directory.")

    actual_manifest_sha = sha256_file(manifest_path)
    if actual_manifest_sha != expected:
        raise ValueError(
            f"Manifest SHA-256 mismatch: expected {expected}, got {actual_manifest_sha}."
        )

    raw_text = manifest_path.read_text(encoding="utf-8-sig")
    data = json.loads(raw_text)
    if not isinstance(data, dict) or set(data.keys()) != {"schema", "files"}:
        raise ValueError(
            "Manifest JSON must be an object with exact keys {'schema', 'files'}."
        )
    if data["schema"] != EXPECTED_SCHEMA:
        raise ValueError(f"Unexpected manifest schema: {data['schema']!r}")

    files = data["files"]
    if not isinstance(files, list) or len(files) == 0:
        raise ValueError("Manifest 'files' must be a non-empty JSON array.")

    manifest_map: dict[str, str] = {}
    for entry in files:
        if not isinstance(entry, dict) or set(entry.keys()) != {"path", "sha256"}:
            raise ValueError(f"Invalid manifest file entry object: {entry!r}")
        rel = validate_rel_path(entry["path"])
        if rel in manifest_map:
            raise ValueError(f"Duplicate manifest entry path: {rel!r}")
        digest = entry["sha256"]
        if not isinstance(digest, str) or not HEX64_RE.fullmatch(digest):
            raise ValueError(f"Invalid SHA-256 digest for {rel!r}: {digest!r}")
        manifest_map[rel] = digest

    disk_paths: set[str] = set()
    for current_root, dir_names, file_names in os.walk(bundle_root, followlinks=False):
        root_path = Path(current_root)
        for dname in dir_names:
            dpath = root_path / dname
            st = os.lstat(dpath)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                raise ValueError(f"Symlink or non-directory entry forbidden: {dpath}")
        for fname in file_names:
            fpath = root_path / fname
            if not is_regular_non_symlink(fpath):
                raise ValueError(f"Symlink or non-regular file forbidden: {fpath}")
            resolved = fpath.resolve(strict=True)
            if not resolved.is_relative_to(bundle_root):
                raise ValueError(f"File escapes bundle directory: {fpath}")
            disk_paths.add(resolved.relative_to(bundle_root).as_posix())

    expected_disk = set(manifest_map.keys()) | {MANIFEST_NAME}
    missing = sorted(expected_disk - disk_paths)
    extra = sorted(disk_paths - expected_disk)
    if missing:
        raise ValueError(f"Missing bundle file(s): {', '.join(missing)}")
    if extra:
        raise ValueError(f"Unexpected extra bundle file(s): {', '.join(extra)}")

    for rel, declared_sha in sorted(manifest_map.items()):
        target = bundle_root / Path(*rel.split("/"))
        actual_sha = sha256_file(target)
        if actual_sha != declared_sha:
            raise ValueError(
                f"SHA-256 mismatch for {rel}: expected {declared_sha}, got {actual_sha}."
            )

    return len(manifest_map)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify RPA bundle manifest and file digests."
    )
    parser.add_argument(
        "--bundle-dir", required=True, help="Path to rpa-bundle directory."
    )
    parser.add_argument(
        "--expected-manifest-sha256",
        default=os.environ.get("EXPECTED_MANIFEST_SHA256", ""),
        help="Expected lowercase 64-hex SHA-256 of manifest.sha256.json.",
    )
    ns = parser.parse_args(argv)
    count = verify_bundle(Path(ns.bundle_dir), ns.expected_manifest_sha256)
    print(f"Verified {count} bundle file(s) and manifest.sha256.json.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
