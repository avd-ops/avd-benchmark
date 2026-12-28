"""Unit tests for scripts/ci/verify_rpa_bundle_manifest.py and build-rpa-worker.yml OIDC containment."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts" / "ci"))

import verify_rpa_bundle_manifest as verifier

SHA40_RE = re.compile(r"^[0-9a-f]{40}$")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_bundle(root: Path, files: dict[str, bytes]) -> str:
    entries = []
    for rel, content in sorted(files.items()):
        target = root / Path(*rel.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
        entries.append({"path": rel, "sha256": _sha256(content)})
    manifest = {"schema": "avd-benchmark-rpa-manifest/v1", "files": entries}
    raw = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")
    (root / "manifest.sha256.json").write_bytes(raw)
    return _sha256(raw)


class VerifyRpaBundleManifestTests(unittest.TestCase):
    def test_accepts_flat_single_and_nested_bundles(self) -> None:
        cases = [
            {"single.exe": b"one"},
            {"a.exe": b"alpha", "b.dll": b"beta"},
            {"a.exe": b"alpha", "sub/dir/native.dll": b"nested"},
        ]
        for files in cases:
            with (
                self.subTest(files=list(files.keys())),
                tempfile.TemporaryDirectory() as td,
            ):
                bundle = Path(td) / "rpa-bundle"
                bundle.mkdir()
                expected = _write_bundle(bundle, files)
                self.assertEqual(verifier.verify_bundle(bundle, expected), len(files))

    def test_rejects_manifest_sha_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bundle = Path(td)
            expected = _write_bundle(bundle, {"a.exe": b"ok"})
            wrong = ("0" if expected[0] != "0" else "1") + expected[1:]
            with self.assertRaisesRegex(ValueError, "Manifest SHA-256 mismatch"):
                verifier.verify_bundle(bundle, wrong)

    def test_rejects_tampered_file_hash(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bundle = Path(td)
            expected = _write_bundle(bundle, {"a.exe": b"original"})
            (bundle / "a.exe").write_bytes(b"tampered")
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch for a.exe"):
                verifier.verify_bundle(bundle, expected)

    def test_rejects_missing_and_extra_files(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bundle = Path(td)
            expected = _write_bundle(bundle, {"a.exe": b"ok", "b.dll": b"ok"})
            (bundle / "b.dll").unlink()
            with self.assertRaisesRegex(ValueError, "Missing bundle file"):
                verifier.verify_bundle(bundle, expected)

        with tempfile.TemporaryDirectory() as td:
            bundle = Path(td)
            expected = _write_bundle(bundle, {"a.exe": b"ok"})
            (bundle / "sneaky.dll").write_bytes(b"extra")
            with self.assertRaisesRegex(ValueError, "Unexpected extra bundle file"):
                verifier.verify_bundle(bundle, expected)

    def test_rejects_bad_paths_duplicates_and_schema(self) -> None:
        bad_paths = [
            "../escape.dll",
            "sub/../a.dll",
            "sub\\a.dll",
            "C:/a.dll",
            "/etc/passwd",
            "~/a.dll",
            "manifest.sha256.json",
        ]
        for bad in bad_paths:
            with self.subTest(path=bad), tempfile.TemporaryDirectory() as td:
                bundle = Path(td)
                raw = json.dumps(
                    {
                        "schema": "avd-benchmark-rpa-manifest/v1",
                        "files": [{"path": bad, "sha256": _sha256(b"x")}],
                    }
                ).encode("utf-8")
                (bundle / "manifest.sha256.json").write_bytes(raw)
                with self.assertRaises(ValueError):
                    verifier.verify_bundle(bundle, _sha256(raw))

        with tempfile.TemporaryDirectory() as td:
            bundle = Path(td)
            digest = _sha256(b"x")
            raw = json.dumps(
                {
                    "schema": "avd-benchmark-rpa-manifest/v1",
                    "files": [
                        {"path": "a.exe", "sha256": digest},
                        {"path": "a.exe", "sha256": digest},
                    ],
                }
            ).encode("utf-8")
            (bundle / "manifest.sha256.json").write_bytes(raw)
            with self.assertRaisesRegex(ValueError, "Duplicate manifest entry"):
                verifier.verify_bundle(bundle, _sha256(raw))

        with tempfile.TemporaryDirectory() as td:
            bundle = Path(td)
            raw = json.dumps(
                {
                    "schema": "wrong/v1",
                    "files": [{"path": "a.exe", "sha256": _sha256(b"x")}],
                }
            ).encode("utf-8")
            (bundle / "manifest.sha256.json").write_bytes(raw)
            with self.assertRaisesRegex(ValueError, "Unexpected manifest schema"):
                verifier.verify_bundle(bundle, _sha256(raw))

        with tempfile.TemporaryDirectory() as td:
            bundle = Path(td)
            raw = json.dumps(
                {
                    "schema": "avd-benchmark-rpa-manifest/v1",
                    "files": [{"path": "a.exe", "sha256": _sha256(b"x")}],
                    "extra": True,
                }
            ).encode("utf-8")
            (bundle / "manifest.sha256.json").write_bytes(raw)
            with self.assertRaisesRegex(ValueError, "exact keys"):
                verifier.verify_bundle(bundle, _sha256(raw))

    def test_rejects_symlink_when_supported(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bundle = Path(td) / "bundle"
            bundle.mkdir()
            outside = Path(td) / "outside.bin"
            outside.write_bytes(b"secret")
            expected = _write_bundle(bundle, {"a.exe": b"ok"})
            link_path = bundle / "link.bin"
            try:
                os.symlink(outside, link_path)
            except OSError:
                self.skipTest(
                    "OS does not permit creating symlinks without elevated privilege."
                )
            with self.assertRaisesRegex(ValueError, "Symlink"):
                verifier.verify_bundle(bundle, expected)

    def test_rejects_empty_files_invalid_digest_and_cli_env_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bundle = Path(td)
            raw = json.dumps(
                {"schema": "avd-benchmark-rpa-manifest/v1", "files": []}
            ).encode("utf-8")
            (bundle / "manifest.sha256.json").write_bytes(raw)
            with self.assertRaisesRegex(ValueError, "non-empty JSON array"):
                verifier.verify_bundle(bundle, _sha256(raw))

        with tempfile.TemporaryDirectory() as td:
            bundle = Path(td)
            raw = json.dumps(
                {
                    "schema": "avd-benchmark-rpa-manifest/v1",
                    "files": [{"path": "a.exe", "sha256": "not-a-hex-digest"}],
                }
            ).encode("utf-8")
            (bundle / "manifest.sha256.json").write_bytes(raw)
            with self.assertRaisesRegex(ValueError, "Invalid SHA-256 digest"):
                verifier.verify_bundle(bundle, _sha256(raw))

        with tempfile.TemporaryDirectory() as td:
            bundle = Path(td)
            expected = _write_bundle(bundle, {"a.exe": b"ok"})
            self.assertEqual(
                verifier.main(
                    ["--bundle-dir", str(bundle), "--expected-manifest-sha256", expected]
                ),
                0,
            )
            wrong = ("0" if expected[0] != "0" else "1") + expected[1:]
            with self.assertRaisesRegex(ValueError, "Manifest SHA-256 mismatch"):
                verifier.main(
                    ["--bundle-dir", str(bundle), "--expected-manifest-sha256", wrong]
                )


class BuildRpaWorkerWorkflowStructureTests(unittest.TestCase):
    @staticmethod
    def _assert_no_run_interpolation(lines: list[str]) -> None:
        in_run = False
        run_indent = 0
        for lineno, line in enumerate(lines, 1):
            stripped = line.lstrip()
            indent = len(line) - len(stripped)
            if in_run:
                if stripped and indent <= run_indent:
                    in_run = False
                elif "${{" in line:
                    raise AssertionError(
                        f"Expression interpolation inside run block at line {lineno}: {line}"
                    )
            if re.match(r"^\s*run:\s*", line):
                if "${{" in line:
                    raise AssertionError(
                        f"Expression interpolation in run line {lineno}: {line}"
                    )
                if stripped.endswith(("|", ">")):
                    in_run = True
                    run_indent = indent

    def test_workflow_enforces_oidc_containment(self) -> None:
        wf_path = REPO_ROOT / ".github" / "workflows" / "build-rpa-worker.yml"
        text = wf_path.read_text(encoding="utf-8")
        lines = text.splitlines()

        self.assertIn("permissions: {}", lines)
        self.assertIn("concurrency:", lines)

        # Split into build and attest job sections
        build_idx = next(i for i, line in enumerate(lines) if line == "  build:")
        attest_idx = next(i for i, line in enumerate(lines) if line == "  attest:")
        build_block = "\n".join(lines[build_idx:attest_idx])
        attest_block = "\n".join(lines[attest_idx:])

        # PR-reachable build job must never carry id-token or attestations write
        self.assertNotIn("id-token", build_block)
        self.assertNotIn("attestations", build_block)
        self.assertIn("timeout-minutes:", build_block)

        # All three net48 projects must build with RestoreLockedMode=true
        for proj in ("FixtureApp", "RpaWorker", "DriverCapture"):
            self.assertIn(f"AvdBenchmark.{proj}.csproj -c Release -p:RestoreLockedMode=true", build_block)

        # Privileged attest job must be main push only, zero checkout, merge-multiple: false
        self.assertIn(
            "if: github.event_name == 'push' && github.ref == 'refs/heads/main'",
            attest_block,
        )
        self.assertIn("timeout-minutes:", attest_block)
        self.assertIn("id-token: write", attest_block)
        self.assertIn("attestations: write", attest_block)
        self.assertNotIn("actions/checkout", attest_block)
        self.assertIn("merge-multiple: false", attest_block)
        self.assertIn("subject-path: 'out/rpa-bundle/**'", attest_block)

        # Every uses: must be pinned to a 40-char hex commit SHA
        uses_matches = re.findall(r"uses:\s*([^@\s]+)@([^\s#]+)", text)
        self.assertGreaterEqual(len(uses_matches), 5)
        for action, ref in uses_matches:
            self.assertRegex(
                ref, SHA40_RE, f"Action {action} not pinned to 40-char SHA: {ref}"
            )

        self._assert_no_run_interpolation(lines)

    def test_release_workflow_and_lockfiles_enforced(self) -> None:
        rel_path = REPO_ROOT / ".github" / "workflows" / "release.yml"
        text = rel_path.read_text(encoding="utf-8")
        lines = text.splitlines()

        self.assertIn("permissions: {}", lines)
        uses_matches = re.findall(r"uses:\s*([^@\s]+)@([^\s#]+)", text)
        self.assertGreaterEqual(len(uses_matches), 7)
        for action, ref in uses_matches:
            self.assertRegex(
                ref, SHA40_RE, f"Action {action} in release.yml not pinned to 40-char SHA: {ref}"
            )
        self._assert_no_run_interpolation(lines)

        build_idx = next(i for i, line in enumerate(lines) if line == "  build-rpa-release:")
        verify_idx = next(i for i, line in enumerate(lines) if line == "  verify-rpa-release:")
        release_idx = next(i for i, line in enumerate(lines) if line == "  release:")
        build_block = "\n".join(lines[build_idx:verify_idx])
        verify_block = "\n".join(lines[verify_idx:release_idx])
        release_block = "\n".join(lines[release_idx:])

        self.assertIn("runs-on: windows-latest", build_block)
        self.assertIn("timeout-minutes: 30", build_block)
        self.assertNotIn("id-token", build_block)
        self.assertIn("AvdBenchmark.RpaWorker.exe --self-test", build_block)
        self.assertIn("AvdBenchmark.DriverCapture.exe --self-test", build_block)
        self.assertIn("verify_rpa_bundle_manifest.py", build_block)
        for proj in ("FixtureApp", "RpaWorker", "DriverCapture"):
            self.assertIn(f"AvdBenchmark.{proj}.csproj -c Release -p:RestoreLockedMode=true", build_block)

        self.assertNotIn("actions/checkout", verify_block)
        self.assertIn("merge-multiple: false", verify_block)
        self.assertIn("id-token: write", verify_block)
        self.assertIn("attestations: write", verify_block)
        self.assertIn("actions/attest-build-provenance@", verify_block)

        self.assertIn("needs: [build-rpa-release, verify-rpa-release]", release_block)
        self.assertIn("artifact-name: 'rpa-release-assets'", release_block)

        for proj in ("FixtureApp", "RpaWorker", "DriverCapture"):
            proj_dir = REPO_ROOT / "src" / f"AvdBenchmark.{proj}"
            csproj = (proj_dir / f"AvdBenchmark.{proj}.csproj").read_text(encoding="utf-8")
            self.assertIn("<RestorePackagesWithLockFile>true</RestorePackagesWithLockFile>", csproj)
            lock_path = proj_dir / "packages.lock.json"
            self.assertTrue(lock_path.is_file(), f"Missing {lock_path}")
            lock_data = json.loads(lock_path.read_text(encoding="utf-8"))
            self.assertGreaterEqual(int(lock_data.get("version", 0)), 1)
            self.assertTrue(bool(lock_data.get("dependencies")), f"Empty dependencies in {lock_path}")


if __name__ == "__main__":
    unittest.main()
