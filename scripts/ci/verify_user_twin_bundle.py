#!/usr/bin/env python3
"""Verify an offline User Digital Twin bundle zip against anchored SHA-256 digests."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import posixpath
import re
import stat
import sys
import zipfile
from pathlib import Path

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
NON_OSS_RE = re.compile(
    r"^(?:interop\.)?(?:redemption(?:64)?\.dll|autoitx.*\.(?:dll|exe))$",
    re.IGNORECASE,
)
EXPECTED_SCHEMA = "avd-benchmark-manifest/v1"
MANIFEST_NAME = "manifest.sha256.json"
REQUIRED_FILES = frozenset(
    {
        "Install-AvdBenchmarkGuest.ps1",
        "twin/ghosts.exe",
        "twin/config/application.json",
        "twin/UPSTREAM-GHOSTS-LICENSE.md",
    }
)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def is_regular_non_symlink(path: Path) -> bool:
    st = os.lstat(path)
    return stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode)


def validate_rel_path(rel: object, *, allow_manifest: bool = False) -> str:
    if not isinstance(rel, str) or not rel:
        raise ValueError(f"Invalid archive/manifest entry path: {rel!r}")
    if "\\" in rel or ":" in rel or rel.startswith(("/", "~")):
        raise ValueError(f"Forbidden path syntax in entry: {rel!r}")
    if "\x00" in rel:
        raise ValueError(f"NUL byte in entry: {rel!r}")
    parts = rel.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError(f"Invalid path segment in entry: {rel!r}")
    if not allow_manifest and rel == MANIFEST_NAME:
        raise ValueError(f"Manifest must not list itself: {rel!r}")
    return rel


def check_non_oss_name(rel: str) -> None:
    leaf = posixpath.basename(rel)
    if NON_OSS_RE.fullmatch(leaf):
        raise ValueError(f"Non-OSS binary disallowed in MIT-only bundle: {rel}")


def verify_bundle_zip(
    bundle_zip: Path,
    expected_zip_sha256: str,
    expected_manifest_sha256: str = "",
) -> int:
    expected_zip = expected_zip_sha256.strip().lower()
    if not HEX64_RE.fullmatch(expected_zip):
        raise ValueError(
            "expected zip SHA-256 must be exactly 64 lowercase hex characters."
        )

    expected_manifest = expected_manifest_sha256.strip().lower()
    if expected_manifest and not HEX64_RE.fullmatch(expected_manifest):
        raise ValueError(
            "expected manifest SHA-256 must be exactly 64 lowercase hex characters."
        )

    if not bundle_zip.exists() or not is_regular_non_symlink(bundle_zip):
        raise ValueError(
            f"Bundle zip must be a regular non-symlink file: {bundle_zip}"
        )

    actual_zip_sha = sha256_file(bundle_zip)
    if actual_zip_sha != expected_zip:
        raise ValueError(
            f"Bundle zip SHA-256 mismatch: expected {expected_zip}, got {actual_zip_sha}."
        )

    zip_entries: dict[str, bytes] = {}
    with zipfile.ZipFile(bundle_zip, "r") as zf:
        for info in zf.infolist():
            mode = (info.external_attr >> 16) & 0o170000
            if mode == stat.S_IFLNK:
                raise ValueError(f"Symlink entry forbidden in zip: {info.filename!r}")
            if info.is_dir():
                continue
            rel = validate_rel_path(info.filename, allow_manifest=True)
            if rel in zip_entries:
                raise ValueError(f"Duplicate zip entry path: {rel!r}")
            check_non_oss_name(rel)
            zip_entries[rel] = zf.read(info)

    if MANIFEST_NAME not in zip_entries:
        raise ValueError(f"Missing root {MANIFEST_NAME} in bundle zip.")

    manifest_raw = zip_entries[MANIFEST_NAME]
    actual_manifest_sha = sha256_bytes(manifest_raw)
    if expected_manifest and actual_manifest_sha != expected_manifest:
        raise ValueError(
            f"Manifest SHA-256 mismatch: expected {expected_manifest}, got {actual_manifest_sha}."
        )

    data = json.loads(manifest_raw.decode("utf-8-sig"))
    allowed_keys = {"schema", "generatedAt", "files"}
    if (
        not isinstance(data, dict)
        or "schema" not in data
        or "files" not in data
        or not set(data.keys()).issubset(allowed_keys)
    ):
        raise ValueError(
            "Manifest JSON must be an object with keys {'schema', 'files'} (and optional 'generatedAt')."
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
        rel = validate_rel_path(entry["path"], allow_manifest=False)
        if rel in manifest_map:
            raise ValueError(f"Duplicate manifest entry path: {rel!r}")
        check_non_oss_name(rel)
        digest = entry["sha256"]
        if not isinstance(digest, str) or not HEX64_RE.fullmatch(digest):
            raise ValueError(f"Invalid SHA-256 digest for {rel!r}: {digest!r}")
        manifest_map[rel] = digest

    expected_zip_set = set(manifest_map.keys()) | {MANIFEST_NAME}
    actual_zip_set = set(zip_entries.keys())
    missing = sorted(expected_zip_set - actual_zip_set)
    extra = sorted(actual_zip_set - expected_zip_set)
    if missing:
        raise ValueError(f"Missing bundle zip file(s): {', '.join(missing)}")
    if extra:
        raise ValueError(f"Unexpected extra bundle zip file(s): {', '.join(extra)}")

    missing_required = sorted(REQUIRED_FILES - actual_zip_set)
    if missing_required:
        raise ValueError(
            f"Missing required guest bundle file(s): {', '.join(missing_required)}"
        )

    for rel, declared_sha in sorted(manifest_map.items()):
        actual_sha = sha256_bytes(zip_entries[rel])
        if actual_sha != declared_sha:
            raise ValueError(
                f"SHA-256 mismatch for {rel}: expected {declared_sha}, got {actual_sha}."
            )

    return len(manifest_map)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify offline User Digital Twin bundle zip and manifest digests."
    )
    parser.add_argument(
        "--bundle-zip", required=True, help="Path to offline bundle zip archive."
    )
    parser.add_argument(
        "--expected-zip-sha256",
        default=os.environ.get("EXPECTED_ZIP_SHA256", ""),
        help="Expected lowercase 64-hex SHA-256 of the bundle zip archive.",
    )
    parser.add_argument(
        "--expected-manifest-sha256",
        default=os.environ.get("EXPECTED_MANIFEST_SHA256", ""),
        help="Optional expected lowercase 64-hex SHA-256 of manifest.sha256.json.",
    )
    ns = parser.parse_args(argv)
    count = verify_bundle_zip(
        Path(ns.bundle_zip),
        ns.expected_zip_sha256,
        ns.expected_manifest_sha256,
    )
    print(f"Verified {count} bundle file(s), manifest.sha256.json, and zip digest.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, OSError, json.JSONDecodeError, zipfile.BadZipFile) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
