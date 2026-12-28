"""Unit tests for scripts/ci/verify_user_twin_bundle.py and build-user-twin.yml OIDC containment."""

from __future__ import annotations

import hashlib
import json
import re
import stat
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts" / "ci"))

import verify_user_twin_bundle as verifier

SHA40_RE = re.compile(r"^[0-9a-f]{40}$")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _base_files() -> dict[str, bytes]:
    return {
        "Install-AvdBenchmarkGuest.ps1": b"# installer\n",
        "twin/ghosts.exe": b"ghosts-bin",
        "twin/config/application.json": b'{"HandlersIsEnabled":true}\n',
        "twin/UPSTREAM-GHOSTS-LICENSE.md": b"MIT License\n",
    }


def _write_bundle_zip(
    zip_path: Path,
    files: dict[str, bytes],
    *,
    manifest_override: dict[str, object] | None = None,
    extra_zip_files: dict[str, bytes] | None = None,
    omit_from_zip: set[str] | None = None,
    symlink_name: str | None = None,
) -> tuple[str, str]:
    entries = [
        {"path": rel, "sha256": _sha256(content)}
        for rel, content in sorted(files.items())
    ]
    manifest: dict[str, object] = (
        manifest_override
        if manifest_override is not None
        else {
            "schema": "avd-benchmark-manifest/v1",
            "generatedAt": "2026-12-27T00:00:00Z",
            "files": entries,
        }
    )
    manifest_raw = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")
    omit = omit_from_zip or set()

    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel, content in sorted(files.items()):
            if rel in omit:
                continue
            zf.writestr(rel, content)
        for rel, content in sorted((extra_zip_files or {}).items()):
            zf.writestr(rel, content)
        if symlink_name:
            info = zipfile.ZipInfo(symlink_name)
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(info, "target")
        zf.writestr("manifest.sha256.json", manifest_raw)

    return _sha256(zip_path.read_bytes()), _sha256(manifest_raw)


class VerifyUserTwinBundleTests(unittest.TestCase):
    def test_accepts_valid_offline_bundle_zip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            zp = Path(td) / "bundle.zip"
            files = _base_files()
            zip_sha, manifest_sha = _write_bundle_zip(zp, files)
            self.assertEqual(
                verifier.verify_bundle_zip(zp, zip_sha, manifest_sha), len(files)
            )
            self.assertEqual(verifier.verify_bundle_zip(zp, zip_sha), len(files))

    def test_rejects_zip_and_manifest_sha_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            zp = Path(td) / "bundle.zip"
            zip_sha, manifest_sha = _write_bundle_zip(zp, _base_files())
            bad_zip = ("0" if zip_sha[0] != "0" else "1") + zip_sha[1:]
            bad_manifest = ("0" if manifest_sha[0] != "0" else "1") + manifest_sha[1:]
            with self.assertRaisesRegex(ValueError, "Bundle zip SHA-256 mismatch"):
                verifier.verify_bundle_zip(zp, bad_zip, manifest_sha)
            with self.assertRaisesRegex(ValueError, "Manifest SHA-256 mismatch"):
                verifier.verify_bundle_zip(zp, zip_sha, bad_manifest)

    def test_rejects_tampered_missing_and_extra_zip_files(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            zp = Path(td) / "tampered.zip"
            files = _base_files()
            entries = [
                {"path": rel, "sha256": _sha256(content)}
                for rel, content in sorted(files.items())
            ]
            files["twin/ghosts.exe"] = b"tampered"
            zip_sha, manifest_sha = _write_bundle_zip(
                zp,
                files,
                manifest_override={
                    "schema": "avd-benchmark-manifest/v1",
                    "files": entries,
                },
            )
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch for twin/ghosts.exe"):
                verifier.verify_bundle_zip(zp, zip_sha, manifest_sha)

        with tempfile.TemporaryDirectory() as td:
            zp = Path(td) / "missing.zip"
            zip_sha, manifest_sha = _write_bundle_zip(
                zp, _base_files(), omit_from_zip={"twin/ghosts.exe"}
            )
            with self.assertRaisesRegex(ValueError, "Missing bundle zip file"):
                verifier.verify_bundle_zip(zp, zip_sha, manifest_sha)

        with tempfile.TemporaryDirectory() as td:
            zp = Path(td) / "extra.zip"
            zip_sha, manifest_sha = _write_bundle_zip(
                zp, _base_files(), extra_zip_files={"twin/extra.dll": b"x"}
            )
            with self.assertRaisesRegex(ValueError, "Unexpected extra bundle zip file"):
                verifier.verify_bundle_zip(zp, zip_sha, manifest_sha)

    def test_rejects_non_oss_binaries_and_missing_required_files(self) -> None:
        for bad_rel in (
            "twin/lib/Redemption64.dll",
            "twin/Redemption.dll",
            "twin/AutoItX3_x64.dll",
            "twin/Interop.AutoItX3Lib.dll",
        ):
            with self.subTest(bad_rel=bad_rel), tempfile.TemporaryDirectory() as td:
                zp = Path(td) / "nonoss.zip"
                files = _base_files()
                files[bad_rel] = b"non-oss"
                zip_sha, manifest_sha = _write_bundle_zip(zp, files)
                with self.assertRaisesRegex(ValueError, "Non-OSS binary disallowed"):
                    verifier.verify_bundle_zip(zp, zip_sha, manifest_sha)

        with tempfile.TemporaryDirectory() as td:
            zp = Path(td) / "noreq.zip"
            files = _base_files()
            del files["twin/ghosts.exe"]
            zip_sha, manifest_sha = _write_bundle_zip(zp, files)
            with self.assertRaisesRegex(ValueError, "Missing required guest bundle file"):
                verifier.verify_bundle_zip(zp, zip_sha, manifest_sha)

    def test_rejects_traversal_and_symlink_entries(self) -> None:
        for bad_path in (
            "../escape.dll",
            "twin/../a.dll",
            "twin\\a.dll",
            "C:/a.dll",
            "/etc/passwd",
        ):
            with self.subTest(bad_path=bad_path), tempfile.TemporaryDirectory() as td:
                zp = Path(td) / "traversal.zip"
                zip_sha, manifest_sha = _write_bundle_zip(
                    zp, _base_files(), extra_zip_files={bad_path: b"x"}
                )
                with self.assertRaises(ValueError):
                    verifier.verify_bundle_zip(zp, zip_sha, manifest_sha)

        with tempfile.TemporaryDirectory() as td:
            zp = Path(td) / "symlink.zip"
            zip_sha, manifest_sha = _write_bundle_zip(
                zp, _base_files(), symlink_name="twin/link.dll"
            )
            with self.assertRaisesRegex(ValueError, "Symlink entry forbidden"):
                verifier.verify_bundle_zip(zp, zip_sha, manifest_sha)


def _extract_job_block(lines: list[str], job_name: str) -> str:
    start_idx = next(
        (i for i, line in enumerate(lines) if line == f"  {job_name}:"),
        None,
    )
    if start_idx is None:
        raise AssertionError(f"Job '{job_name}' not found in workflow")
    end_idx = len(lines)
    for i in range(start_idx + 1, len(lines)):
        line = lines[i]
        if re.match(r"^  [A-Za-z0-9_-]+:\s*$", line) or (
            line and not line.startswith(" ") and not line.startswith("#")
        ):
            end_idx = i
            break
    return "\n".join(lines[start_idx:end_idx])


def _extract_trigger_block(lines: list[str], trigger_name: str) -> str:
    on_idx = next((i for i, line in enumerate(lines) if line == "on:"), None)
    if on_idx is None:
        raise AssertionError("Top-level 'on:' block not found in workflow")
    on_end = len(lines)
    for i in range(on_idx + 1, len(lines)):
        line = lines[i]
        if line and not line.startswith(" ") and not line.startswith("#"):
            on_end = i
            break
    start_idx = next(
        (
            i
            for i in range(on_idx + 1, on_end)
            if lines[i] == f"  {trigger_name}:"
        ),
        None,
    )
    if start_idx is None:
        raise AssertionError(f"Trigger '{trigger_name}' not found under 'on:'")
    end_idx = on_end
    for i in range(start_idx + 1, on_end):
        if re.match(r"^  [A-Za-z0-9_-]+:\s*$", lines[i]):
            end_idx = i
            break
    return "\n".join(lines[start_idx:end_idx])


class BuildUserTwinWorkflowStructureTests(unittest.TestCase):
    def test_workflow_enforces_oidc_containment(self) -> None:
        wf_path = REPO_ROOT / ".github" / "workflows" / "build-user-twin.yml"
        text = wf_path.read_text(encoding="utf-8")
        lines = text.splitlines()

        self.assertIn("permissions: {}", lines)
        self.assertIn("concurrency:", lines)

        build_block = _extract_job_block(lines, "build")
        attest_block = _extract_job_block(lines, "attest")

        self.assertNotIn("id-token", build_block)
        self.assertNotIn("attestations", build_block)
        self.assertIn("timeout-minutes:", build_block)
        self.assertIn("dotnet-version: '11.0.x'", build_block)
        self.assertNotIn("PublishSingleFile", text)

        self.assertIn("needs: build", attest_block)
        self.assertNotIn("browser-edge-smoke", attest_block)
        self.assertIn(
            "if: (github.event_name == 'push' || github.event_name == 'workflow_dispatch') && github.ref == 'refs/heads/main'",
            attest_block,
        )
        self.assertIn("timeout-minutes:", attest_block)
        self.assertIn("id-token: write", attest_block)
        self.assertIn("attestations: write", attest_block)
        self.assertNotIn("actions/checkout", attest_block)
        self.assertIn("merge-multiple: false", attest_block)
        self.assertIn(
            "subject-path: 'out/user-twin-release/avd-user-twin-offline-bundle-win-x64.zip'",
            attest_block,
        )

        uses_matches = re.findall(r"uses:\s*([^@\s]+)@([^\s#]+)", text)
        self.assertGreaterEqual(len(uses_matches), 5)
        for action, ref in uses_matches:
            self.assertRegex(
                ref, SHA40_RE, f"Action {action} not pinned to 40-char SHA: {ref}"
            )

        in_run = False
        run_indent = 0
        for lineno, line in enumerate(lines, 1):
            stripped = line.lstrip()
            indent = len(line) - len(stripped)
            if in_run:
                if stripped and indent <= run_indent:
                    in_run = False
                elif "${{" in line:
                    self.fail(
                        f"Expression interpolation inside run block at line {lineno}: {line}"
                    )
            if re.match(r"^\s*run:\s*", line):
                if "${{" in line:
                    self.fail(f"Expression interpolation in run line {lineno}: {line}")
                if stripped.endswith(("|", ">")):
                    in_run = True
                    run_indent = indent

    def test_browser_edge_smoke_job_is_isolated_and_pinned(self) -> None:
        wf_path = REPO_ROOT / ".github" / "workflows" / "build-user-twin.yml"
        text = wf_path.read_text(encoding="utf-8")
        lines = text.splitlines()

        smoke_block = _extract_job_block(lines, "browser-edge-smoke")
        attest_block = _extract_job_block(lines, "attest")

        self.assertIn("runs-on: windows-latest", smoke_block)
        self.assertIn("timeout-minutes:", smoke_block)
        self.assertRegex(
            smoke_block,
            r"(?m)^    permissions:\r?\n      contents: read\s*$",
        )
        self.assertNotIn("id-token", smoke_block)
        self.assertNotIn("attestations", smoke_block)
        self.assertNotIn("secrets.", smoke_block)
        self.assertNotIn("upload-artifact", smoke_block)
        self.assertNotIn("needs:", smoke_block)
        self.assertNotIn("browser-edge-smoke", attest_block)
        self.assertIn("needs: build", attest_block)

        smoke_uses = re.findall(r"uses:\s*([^@\s]+)@([^\s#]+)", smoke_block)
        self.assertGreaterEqual(len(smoke_uses), 3)
        for action, ref in smoke_uses:
            self.assertRegex(
                ref,
                SHA40_RE,
                f"Smoke job action {action} not pinned to 40-char SHA: {ref}",
            )

        smoke_lines = smoke_block.splitlines()
        in_run = False
        run_indent = 0
        for lineno, line in enumerate(smoke_lines, 1):
            stripped = line.lstrip()
            indent = len(line) - len(stripped)
            if in_run:
                if stripped and indent <= run_indent:
                    in_run = False
                elif "${{" in line:
                    self.fail(
                        f"Expression interpolation inside smoke run block at line {lineno}: {line}"
                    )
            if re.match(r"^\s*run:\s*", line):
                if "${{" in line:
                    self.fail(
                        f"Expression interpolation in smoke run line {lineno}: {line}"
                    )
                if stripped.endswith(("|", ">")):
                    in_run = True
                    run_indent = indent

    def test_phase2b_trigger_paths_cover_push_and_pull_request(self) -> None:
        wf_path = REPO_ROOT / ".github" / "workflows" / "build-user-twin.yml"
        lines = wf_path.read_text(encoding="utf-8").splitlines()

        push_block = _extract_trigger_block(lines, "push")
        pr_block = _extract_trigger_block(lines, "pull_request")

        required_paths = (
            "infra/sidecar-vm/**",
            "packaging/federalavd/Save-AvdEdgeWebDriver.ps1",
            "packaging/federalavd/Set-AvdUserTwinPhase2bIsolation.ps1",
            "packaging/federalavd/Install-AvdBenchmarkGuest.ps1",
            "scripts/twin/Invoke-AvdUserTwinSession1.ps1",
            "templates/user-twin/**",
        )
        for trigger_name, block in (("push", push_block), ("pull_request", pr_block)):
            for rel_path in required_paths:
                self.assertIn(
                    f"'{rel_path}'",
                    block,
                    f"Missing Phase 2b path '{rel_path}' in {trigger_name}.paths",
                )


if __name__ == "__main__":
    unittest.main()
