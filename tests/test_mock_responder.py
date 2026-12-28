# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.

import ast
import hashlib
import http.client
import inspect
import io
import json
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SIDECAR_DIR = REPO_ROOT / "infra" / "sidecar-vm"
MOCK_RESPONDER_PATH = SIDECAR_DIR / "mock_responder.py"
TEST_SELF_PATH = Path(__file__).resolve()


def find_openssl() -> str:
    direct = shutil.which("openssl")
    if direct:
        return direct
    git_bin = shutil.which("git")
    if git_bin:
        git_root = Path(git_bin).resolve().parent.parent
        for candidate in (
            git_root / "usr" / "bin" / "openssl.exe",
            git_root / "mingw64" / "bin" / "openssl.exe",
            git_root / "bin" / "openssl.exe",
            git_root / "usr" / "bin" / "openssl",
        ):
            if candidate.is_file():
                return str(candidate)
    raise RuntimeError("Portable openssl executable not found on PATH or alongside git.")


def run_openssl(openssl_bin: str, args: list[str], cwd: Path) -> None:
    proc = subprocess.run(
        [openssl_bin, *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"openssl {' '.join(args)} failed (rc={proc.returncode}): {proc.stderr.strip()}"
        )


def create_ca(openssl_bin: str, out_dir: Path, prefix: str, cn: str) -> tuple[Path, Path]:
    key_path = out_dir / f"{prefix}.key"
    crt_path = out_dir / f"{prefix}.crt"
    cnf_path = out_dir / f"{prefix}.cnf"
    cnf_path.write_text(
        "\n".join(
            [
                "[req]",
                "distinguished_name = dn",
                "x509_extensions = v3_ca",
                "prompt = no",
                "",
                "[dn]",
                f"CN = {cn}",
                "",
                "[v3_ca]",
                "subjectKeyIdentifier = hash",
                "authorityKeyIdentifier = keyid:always,issuer",
                "basicConstraints = critical, CA:true",
                "keyUsage = critical, keyCertSign, cRLSign",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    run_openssl(
        openssl_bin,
        [
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "2",
            "-keyout",
            str(key_path),
            "-out",
            str(crt_path),
            "-config",
            str(cnf_path),
        ],
        out_dir,
    )
    return key_path, crt_path


def create_leaf_cert(
    openssl_bin: str,
    out_dir: str | Path,
    name: str,
    ca_key: Path,
    ca_crt: Path,
    cn: str,
    eku_list: list[str],
    san_list: list[str],
) -> tuple[Path, Path]:
    work = Path(out_dir)
    key_path = work / f"{name}.key"
    csr_path = work / f"{name}.csr"
    crt_path = work / f"{name}.crt"
    cnf_path = work / f"{name}.cnf"

    ext_lines = [
        "[v3_leaf]",
        "basicConstraints = critical, CA:false",
        "keyUsage = critical, digitalSignature, keyEncipherment",
        f"extendedKeyUsage = {', '.join(eku_list)}",
        f"subjectAltName = {', '.join(san_list)}",
    ]
    cnf_path.write_text(
        "\n".join(
            [
                "[req]",
                "distinguished_name = dn",
                "req_extensions = v3_leaf",
                "prompt = no",
                "",
                "[dn]",
                f"CN = {cn}",
                "",
                *ext_lines,
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    run_openssl(
        openssl_bin,
        [
            "req",
            "-new",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key_path),
            "-out",
            str(csr_path),
            "-config",
            str(cnf_path),
        ],
        work,
    )
    run_openssl(
        openssl_bin,
        [
            "x509",
            "-req",
            "-in",
            str(csr_path),
            "-CA",
            str(ca_crt),
            "-CAkey",
            str(ca_key),
            "-CAcreateserial",
            "-out",
            str(crt_path),
            "-days",
            "2",
            "-extensions",
            "v3_leaf",
            "-extfile",
            str(cnf_path),
        ],
        work,
    )
    return key_path, crt_path


def _extract_top_level_imports(py_path: Path) -> set[str]:
    tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            imported.add(node.module.split(".", 1)[0])
    return imported


def _start_responder_server(
    module: object, certfile: Path, keyfile: Path, cafile: Path
) -> tuple[object, threading.Thread, int]:
    factory = getattr(module, "create_server", None) or getattr(
        module, "MockResponderServer", None
    )
    if factory is None:
        raise AssertionError(
            "mock_responder.py must export create_server(...) or MockResponderServer"
        )

    sig = inspect.signature(factory)
    kwargs: dict[str, object] = {}
    param_names = set(sig.parameters.keys())

    if "host" in param_names:
        kwargs["host"] = "127.0.0.1"
    elif "bind_host" in param_names:
        kwargs["bind_host"] = "127.0.0.1"
    if "port" in param_names:
        kwargs["port"] = 0
    elif "bind_port" in param_names:
        kwargs["bind_port"] = 0

    for cand, val in (
        ("certfile", str(certfile)),
        ("cert_file", str(certfile)),
        ("server_cert", str(certfile)),
        ("keyfile", str(keyfile)),
        ("key_file", str(keyfile)),
        ("server_key", str(keyfile)),
        ("cafile", str(cafile)),
        ("ca_file", str(cafile)),
        ("ca_cert", str(cafile)),
    ):
        if cand in param_names:
            kwargs[cand] = val

    if "server_address" in param_names:
        kwargs["server_address"] = ("127.0.0.1", 0)

    server = factory(**kwargs)
    port = int(server.server_address[1])
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread, port


class TestMockResponder(unittest.TestCase):
    temp_dir: tempfile.TemporaryDirectory[str]
    ca_crt: Path
    driver_key: Path
    driver_crt: Path
    sut_key: Path
    sut_crt: Path
    wrong_missing_eku_key: Path
    wrong_missing_eku_crt: Path
    wrong_mismatch_san_key: Path
    wrong_mismatch_san_crt: Path
    sidecar_client_key: Path
    sidecar_client_crt: Path
    forged_dns_san_key: Path
    forged_dns_san_crt: Path
    empty_batch_san_key: Path
    empty_batch_san_crt: Path
    mismatched_batch_san_key: Path
    mismatched_batch_san_crt: Path
    untrusted_driver_key: Path
    untrusted_driver_crt: Path
    server: object
    server_thread: threading.Thread
    port: int

    @classmethod
    def setUpClass(cls) -> None:
        if not MOCK_RESPONDER_PATH.is_file():
            raise FileNotFoundError(f"Missing responder module: {MOCK_RESPONDER_PATH}")

        if str(SIDECAR_DIR) not in sys.path:
            sys.path.insert(0, str(SIDECAR_DIR))
        import mock_responder  # type: ignore[import-not-found]

        cls.temp_dir = tempfile.TemporaryDirectory(prefix="avdbm-mock-test-")
        work = Path(cls.temp_dir.name)
        openssl_bin = find_openssl()
        batch_id = "b20261226-0900"

        ca_key, cls.ca_crt = create_ca(openssl_bin, work, "batch-ca", f"avdbm-ca-{batch_id}")
        bad_ca_key, bad_ca_crt = create_ca(openssl_bin, work, "rogue-ca", "rogue-ca")

        server_key, server_crt = create_leaf_cert(
            openssl_bin,
            work,
            "sidecar",
            ca_key,
            cls.ca_crt,
            f"sidecar-01.{batch_id}",
            ["serverAuth", "1.3.6.1.4.1.61111.1.3"],
            [
                f"DNS:sidecar.{batch_id}.avdbm.local",
                "DNS:localhost",
                "IP:127.0.0.1",
                f"URI:urn:avdbm:role:sidecar:{batch_id}",
            ],
        )
        cls.driver_key, cls.driver_crt = create_leaf_cert(
            openssl_bin,
            work,
            "driver",
            ca_key,
            cls.ca_crt,
            f"driver-01.{batch_id}",
            ["clientAuth", "1.3.6.1.4.1.61111.1.1"],
            [
                f"DNS:driver.{batch_id}.avdbm.local",
                f"URI:urn:avdbm:role:driver:{batch_id}",
            ],
        )
        cls.sut_key, cls.sut_crt = create_leaf_cert(
            openssl_bin,
            work,
            "sut",
            ca_key,
            cls.ca_crt,
            f"sut-01.{batch_id}",
            ["serverAuth", "clientAuth", "1.3.6.1.4.1.61111.1.2"],
            [
                f"DNS:sut.{batch_id}.avdbm.local",
                f"URI:urn:avdbm:role:sut:{batch_id}",
            ],
        )
        cls.wrong_missing_eku_key, cls.wrong_missing_eku_crt = create_leaf_cert(
            openssl_bin,
            work,
            "wrong-missing-eku",
            ca_key,
            cls.ca_crt,
            f"wrong-01.{batch_id}",
            ["clientAuth"],
            [
                f"DNS:driver.{batch_id}.avdbm.local",
                f"URI:urn:avdbm:role:driver:{batch_id}",
            ],
        )
        cls.wrong_mismatch_san_key, cls.wrong_mismatch_san_crt = create_leaf_cert(
            openssl_bin,
            work,
            "wrong-mismatch-san",
            ca_key,
            cls.ca_crt,
            f"wrong-02.{batch_id}",
            ["clientAuth", "1.3.6.1.4.1.61111.1.1"],
            [
                f"DNS:sut.{batch_id}.avdbm.local",
                f"URI:urn:avdbm:role:sut:{batch_id}",
            ],
        )
        cls.sidecar_client_key, cls.sidecar_client_crt = create_leaf_cert(
            openssl_bin,
            work,
            "sidecar-client",
            ca_key,
            cls.ca_crt,
            f"sidecar-client.{batch_id}",
            ["clientAuth", "1.3.6.1.4.1.61111.1.3"],
            [
                f"DNS:sidecar.{batch_id}.avdbm.local",
                f"URI:urn:avdbm:role:sidecar:{batch_id}",
            ],
        )
        cls.forged_dns_san_key, cls.forged_dns_san_crt = create_leaf_cert(
            openssl_bin,
            work,
            "forged-dns-san",
            ca_key,
            cls.ca_crt,
            f"forged-dns.{batch_id}",
            ["clientAuth", "1.3.6.1.4.1.61111.1.1"],
            [
                "DNS:driver.evil.com",
                f"URI:urn:avdbm:role:driver:{batch_id}",
            ],
        )
        cls.empty_batch_san_key, cls.empty_batch_san_crt = create_leaf_cert(
            openssl_bin,
            work,
            "empty-batch-san",
            ca_key,
            cls.ca_crt,
            f"empty-batch.{batch_id}",
            ["clientAuth", "1.3.6.1.4.1.61111.1.1"],
            [
                f"DNS:driver.{batch_id}.avdbm.local",
                "URI:urn:avdbm:role:driver:",
            ],
        )
        cls.mismatched_batch_san_key, cls.mismatched_batch_san_crt = create_leaf_cert(
            openssl_bin,
            work,
            "mismatched-batch-san",
            ca_key,
            cls.ca_crt,
            "mismatched-batch",
            ["clientAuth", "1.3.6.1.4.1.61111.1.1"],
            [
                "DNS:driver.batch1.avdbm.local",
                "URI:urn:avdbm:role:driver:batch2",
            ],
        )
        cls.untrusted_driver_key, cls.untrusted_driver_crt = create_leaf_cert(
            openssl_bin,
            work,
            "untrusted-driver",
            bad_ca_key,
            bad_ca_crt,
            f"driver-rogue.{batch_id}",
            ["clientAuth", "1.3.6.1.4.1.61111.1.1"],
            [
                f"DNS:driver.{batch_id}.avdbm.local",
                f"URI:urn:avdbm:role:driver:{batch_id}",
            ],
        )

        cls.server, cls.server_thread, cls.port = _start_responder_server(
            mock_responder, server_crt, server_key, cls.ca_crt
        )
        cls.mtls_server_crt = server_crt
        cls.mtls_server_key = server_key

        cls.browser_key, cls.browser_crt = create_leaf_cert(
            openssl_bin,
            work,
            "browser-mock",
            ca_key,
            cls.ca_crt,
            "mock.internal.example.com",
            ["serverAuth"],
            [
                "DNS:mock.internal.example.com",
                "DNS:localhost",
                "IP:127.0.0.1",
            ],
        )
        # Re-signed cert reusing sidecar mTLS keypair (same SPKI, different thumbprint)
        cls.reused_spki_csr = work / "reused-spki.csr"
        cls.reused_spki_crt = work / "reused-spki.crt"
        cls.reused_spki_cnf = work / "reused-spki.cnf"
        cls.reused_spki_cnf.write_text(
            "[req]\n"
            "distinguished_name = dn\n"
            "req_extensions = v3_leaf\n"
            "prompt = no\n\n"
            "[dn]\n"
            "CN = reused-spki.internal.example.com\n\n"
            "[v3_leaf]\n"
            "basicConstraints = critical, CA:false\n"
            "keyUsage = critical, digitalSignature, keyEncipherment\n"
            "extendedKeyUsage = serverAuth\n"
            "subjectAltName = DNS:mock.internal.example.com, DNS:localhost\n",
            encoding="utf-8",
        )
        run_openssl(
            openssl_bin,
            [
                "req",
                "-new",
                "-key",
                str(server_key),
                "-out",
                str(cls.reused_spki_csr),
                "-config",
                str(cls.reused_spki_cnf),
            ],
            work,
        )
        run_openssl(
            openssl_bin,
            [
                "x509",
                "-req",
                "-in",
                str(cls.reused_spki_csr),
                "-CA",
                str(cls.ca_crt),
                "-CAkey",
                str(ca_key),
                "-CAcreateserial",
                "-out",
                str(cls.reused_spki_crt),
                "-days",
                "2",
                "-extensions",
                "v3_leaf",
                "-extfile",
                str(cls.reused_spki_cnf),
            ],
            work,
        )

        cls.browser_server = mock_responder.create_browser_server(
            host="127.0.0.1",
            port=0,
            browser_cert=str(cls.browser_crt),
            browser_key=str(cls.browser_key),
            server_cert=str(cls.mtls_server_crt),
            server_key=str(cls.mtls_server_key),
        )
        cls.browser_port = int(cls.browser_server.server_address[1])
        cls.browser_thread = threading.Thread(
            target=cls.browser_server.serve_forever, daemon=True
        )
        cls.browser_thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        if hasattr(cls, "browser_server") and cls.browser_server is not None:
            cls.browser_server.shutdown()
            cls.browser_server.server_close()
        if hasattr(cls, "server") and cls.server is not None:
            cls.server.shutdown()
            cls.server.server_close()
        if hasattr(cls, "temp_dir") and cls.temp_dir is not None:
            cls.temp_dir.cleanup()

    def _client_context(self, cert_path: Path | None, key_path: Path | None) -> ssl.SSLContext:
        ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(self.ca_crt))
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        if cert_path is not None and key_path is not None:
            ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        return ctx

    def _request(
        self,
        method: str,
        path: str,
        cert_path: Path | None,
        key_path: Path | None,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        ctx = self._client_context(cert_path, key_path)
        conn = http.client.HTTPSConnection("127.0.0.1", self.port, context=ctx, timeout=5)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            data = resp.read()
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, resp_headers, data
        finally:
            conn.close()

    def test_stdlib_only_imports(self) -> None:
        stdlib = set(sys.stdlib_module_names)
        for path in (MOCK_RESPONDER_PATH, TEST_SELF_PATH):
            imports = _extract_top_level_imports(path)
            allowed = stdlib | {"mock_responder"}
            unexpected = sorted(imports - allowed)
            self.assertEqual(
                unexpected,
                [],
                f"Non-stdlib third-party imports disallowed in {path.name}: {unexpected}",
            )

    def test_driver_mtls_healthz_clock_and_mock_doc(self) -> None:
        status, _, raw = self._request("GET", "/healthz", self.driver_crt, self.driver_key)
        self.assertEqual(status, 200)
        health = json.loads(raw.decode("utf-8"))
        self.assertEqual(health.get("status"), "ok")
        self.assertEqual(health.get("serverRole"), "sidecar")
        self.assertEqual(health.get("clientRole"), "driver")
        self.assertTrue(health.get("mtlsVerified"))

        status, _, raw = self._request("GET", "/clock", self.driver_crt, self.driver_key)
        self.assertEqual(status, 200)
        clock = json.loads(raw.decode("utf-8"))
        self.assertEqual(clock.get("schema"), "avdbm-clock-sample/v1")
        self.assertEqual(clock.get("serverRole"), "sidecar")
        self.assertEqual(clock.get("clientRole"), "driver")
        self.assertGreater(clock.get("monotonicNs", 0), 0)
        self.assertGreater(clock.get("monotonicMs", 0.0), 0.0)
        self.assertLessEqual(clock.get("serverRecvNs", 1), clock.get("serverSendNs", 0))

        status, _, raw = self._request(
            "GET", "/mock/doc/sample.txt", self.driver_crt, self.driver_key
        )
        self.assertEqual(status, 200)
        self.assertTrue(len(raw) > 0)

    def test_sut_mtls_clock_and_mock_state_roundtrip(self) -> None:
        status, _, raw = self._request("GET", "/clock", self.sut_crt, self.sut_key)
        self.assertEqual(status, 200)
        clock = json.loads(raw.decode("utf-8"))
        self.assertEqual(clock.get("clientRole"), "sut")
        self.assertEqual(clock.get("serverRole"), "sidecar")

        payload = json.dumps({"state": "Saved", "doc": "fixture"}).encode("utf-8")
        status, _, _ = self._request(
            "POST",
            "/mock/doc/fixture",
            self.sut_crt,
            self.sut_key,
            body=payload,
            headers={"Content-Type": "application/json"},
        )
        self.assertIn(status, (200, 201))

        status, _, raw = self._request("GET", "/mock/state", self.sut_crt, self.sut_key)
        self.assertEqual(status, 200)
        state = json.loads(raw.decode("utf-8"))
        self.assertEqual(state.get("state"), "Saved")

    def test_missing_client_cert_rejected_at_tls_handshake(self) -> None:
        with self.assertRaises((ssl.SSLError, ConnectionResetError, EOFError, OSError)):
            self._request("GET", "/healthz", None, None)

    def test_untrusted_ca_client_cert_rejected_at_tls_handshake(self) -> None:
        with self.assertRaises((ssl.SSLError, ConnectionResetError, EOFError, OSError)):
            self._request(
                "GET", "/healthz", self.untrusted_driver_crt, self.untrusted_driver_key
            )

    def test_wrong_role_certs_rejected_with_http_403(self) -> None:
        for label, cert, key in (
            ("missing_custom_role_eku", self.wrong_missing_eku_crt, self.wrong_missing_eku_key),
            ("mismatched_role_san", self.wrong_mismatch_san_crt, self.wrong_mismatch_san_key),
            ("sidecar_role_disallowed_as_client", self.sidecar_client_crt, self.sidecar_client_key),
            ("forged_dns_san", self.forged_dns_san_crt, self.forged_dns_san_key),
            ("empty_batch_id_san", self.empty_batch_san_crt, self.empty_batch_san_key),
            ("mismatched_batch_id_sans", self.mismatched_batch_san_crt, self.mismatched_batch_san_key),
        ):
            with self.subTest(case=label):
                status, _, _ = self._request("GET", "/healthz", cert, key)
                self.assertEqual(status, 403, f"Expected HTTP 403 for {label}, got {status}")

    def test_path_traversal_rejected(self) -> None:
        for bad_path in (
            "/mock/doc/../../etc/passwd",
            "/mock/doc/%2e%2e/secret.txt",
            "/mock/doc/sub%5cfile.txt",
        ):
            with self.subTest(path=bad_path):
                status, _, _ = self._request(
                    "GET", bad_path, self.driver_crt, self.driver_key
                )
                self.assertIn(status, (400, 403, 404))

    def test_post_content_length_bounds(self) -> None:
        oversized = b"x" * 65537
        status, _, _ = self._request(
            "POST",
            "/mock/doc/oversize",
            self.driver_crt,
            self.driver_key,
            body=oversized,
            headers={"Content-Type": "application/octet-stream"},
        )
        self.assertEqual(status, 413)

        # Raw socket check for missing/invalid Content-Length on POST (including Python underscore int '1_0')
        for bad_header, expected_rx in (
            ("Content-Length: -1\r\n", r"^HTTP/1\.[01] 400\b"),
            ("Content-Length: notanint\r\n", r"^HTTP/1\.[01] 400\b"),
            ("Content-Length: 1_0\r\n", r"^HTTP/1\.[01] 400\b"),
            ("", r"^HTTP/1\.[01] (400|411)\b"),
        ):
            with self.subTest(header=bad_header.strip() or "missing"):
                ctx = self._client_context(self.driver_crt, self.driver_key)
                with (
                    socket.create_connection(("127.0.0.1", self.port), timeout=5) as raw_sock,
                    ctx.wrap_socket(raw_sock, server_hostname="127.0.0.1") as tls_sock,
                ):
                        req = (
                            "POST /mock/doc/fixture HTTP/1.1\r\n"
                            "Host: 127.0.0.1\r\n"
                            f"{bad_header}"
                            "Connection: close\r\n\r\n"
                        ).encode("ascii")
                        tls_sock.sendall(req)
                        resp_line = tls_sock.recv(1024).decode("ascii", errors="replace")
                        self.assertRegex(resp_line, expected_rx)

    def test_tcp_nodelay_and_single_write_json_response(self) -> None:
        import mock_responder  # type: ignore[import-not-found]

        self.assertTrue(mock_responder.MockResponderHandler.disable_nagle_algorithm)

        class _RecordingWFile:
            def __init__(self) -> None:
                self.writes: list[bytes] = []
                self.flushed = 0

            def write(self, data: bytes) -> int:
                self.writes.append(data)
                return len(data)

            def flush(self) -> None:
                self.flushed += 1

        stub = object.__new__(mock_responder.MockResponderHandler)
        stub.close_connection = False
        stub.wfile = _RecordingWFile()
        stub._send_json(200, {"status": "ok"})
        self.assertEqual(len(stub.wfile.writes), 1)
        self.assertEqual(stub.wfile.flushed, 1)
        self.assertFalse(stub.close_connection)
        head, sep, body = stub.wfile.writes[0].partition(b"\r\n\r\n")
        self.assertEqual(sep, b"\r\n\r\n")
        head_lines = head.split(b"\r\n")
        self.assertEqual(head_lines[0], b"HTTP/1.1 200 OK")
        self.assertIn(b"Content-Type: application/json; charset=utf-8", head_lines)
        self.assertIn(b"Cache-Control: no-store", head_lines)
        self.assertEqual(json.loads(body.decode("utf-8")), {"status": "ok"})

        err_stub = object.__new__(mock_responder.MockResponderHandler)
        err_stub.close_connection = False
        err_stub.wfile = _RecordingWFile()
        err_stub._send_json(400, {"error": "bad"})
        self.assertEqual(len(err_stub.wfile.writes), 1)
        self.assertEqual(err_stub.wfile.flushed, 1)
        self.assertTrue(err_stub.close_connection)
        err_head, _, err_body = err_stub.wfile.writes[0].partition(b"\r\n\r\n")
        self.assertIn(b"Connection: close", err_head.split(b"\r\n"))
        self.assertEqual(json.loads(err_body.decode("utf-8")), {"error": "bad"})

    def test_raw_monotonic_ns_prefers_clock_monotonic_raw(self) -> None:
        if str(SIDECAR_DIR) not in sys.path:
            sys.path.insert(0, str(SIDECAR_DIR))
        import mock_responder  # type: ignore[import-not-found]

        with (
            mock.patch.object(time, "CLOCK_MONOTONIC_RAW", 4, create=True),
            mock.patch.object(time, "clock_gettime_ns", return_value=123456789, create=True) as get_raw,
            mock.patch.object(time, "monotonic_ns", return_value=987654321) as get_mono,
        ):
            self.assertEqual(mock_responder._raw_monotonic_ns(), 123456789)
            get_raw.assert_called_once_with(4)
            get_mono.assert_not_called()

        with (
            mock.patch.object(time, "CLOCK_MONOTONIC_RAW", None, create=True),
            mock.patch.object(time, "monotonic_ns", return_value=987654321) as get_mono,
        ):
            self.assertEqual(mock_responder._raw_monotonic_ns(), 987654321)
            get_mono.assert_called_once()

    def test_keepalive_clock_burst(self) -> None:
        ctx = self._client_context(self.driver_crt, self.driver_key)
        conn = http.client.HTTPSConnection("127.0.0.1", self.port, context=ctx, timeout=5)
        try:
            seqs: list[int] = []
            for _ in range(5):
                conn.request("GET", "/clock")
                resp = conn.getresponse()
                data = resp.read()
                self.assertEqual(resp.status, 200)
                clock = json.loads(data.decode("utf-8"))
                self.assertEqual(clock.get("schema"), "avdbm-clock-sample/v1")
                self.assertLessEqual(clock.get("serverRecvNs", 1), clock.get("serverSendNs", 0))
                seqs.append(int(clock["seq"]))
            self.assertEqual(seqs, sorted(seqs))
            self.assertEqual(len(set(seqs)), 5)
        finally:
            conn.close()

    def _browser_client_context(self) -> ssl.SSLContext:
        ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(self.ca_crt))
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        return ctx

    def _browser_request(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        ctx = self._browser_client_context()
        conn = http.client.HTTPSConnection("127.0.0.1", self.browser_port, context=ctx, timeout=5)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            data = resp.read()
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, resp_headers, data
        finally:
            conn.close()

    def _browser_raw_request(self, raw_bytes: bytes) -> tuple[int, dict[str, str], bytes]:
        ctx = self._browser_client_context()
        with (
            socket.create_connection(("127.0.0.1", self.browser_port), timeout=5) as raw_sock,
            ctx.wrap_socket(raw_sock, server_hostname="127.0.0.1") as tls_sock,
        ):
            tls_sock.sendall(raw_bytes)
            chunks: list[bytes] = []
            while True:
                chunk = tls_sock.recv(8192)
                if not chunk:
                    break
                chunks.append(chunk)
        raw_resp = b"".join(chunks)
        head, _, body = raw_resp.partition(b"\r\n\r\n")
        head_lines = head.decode("iso-8859-1").split("\r\n")
        status_code = int(head_lines[0].split(" ", 2)[1])
        hdrs: dict[str, str] = {}
        for line in head_lines[1:]:
            name, _, val = line.partition(":")
            hdrs[name.strip().lower()] = val.strip()
        return status_code, hdrs, body

    def _assert_browser_security_headers(self, headers: dict[str, str]) -> None:
        expected_csp = (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; "
            "form-action 'self'; base-uri 'none'"
        )
        self.assertEqual(headers.get("content-security-policy"), expected_csp)
        self.assertNotIn("unsafe-inline", headers.get("content-security-policy", "").lower())
        self.assertEqual(headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(headers.get("cache-control"), "no-store")
        self.assertEqual(headers.get("referrer-policy"), "no-referrer")
        self.assertEqual(headers.get("server"), "AvdBenchmarkSidecar/1.0")

    def test_browser_mock_distinct_identity_and_cli_validation(self) -> None:
        import mock_responder  # type: ignore[import-not-found]

        work = Path(self.temp_dir.name)
        dup_cert = work / "dup-sidecar.crt"
        shutil.copyfile(self.mtls_server_crt, dup_cert)

        # 1. Identical path rejected
        with self.assertRaises(ValueError):
            mock_responder.create_browser_server(
                host="127.0.0.1",
                port=0,
                browser_cert=str(self.mtls_server_crt),
                browser_key=str(self.browser_key),
                server_cert=str(self.mtls_server_crt),
                server_key=str(self.mtls_server_key),
            )

        # 2. Distinct path with identical SHA-256 thumbprint rejected
        with self.assertRaisesRegex(ValueError, "thumbprint"):
            mock_responder.create_browser_server(
                host="127.0.0.1",
                port=0,
                browser_cert=str(dup_cert),
                browser_key=str(self.browser_key),
                server_cert=str(self.mtls_server_crt),
                server_key=str(self.mtls_server_key),
            )

        # 3. Distinct cert/thumbprint sharing the same SPKI public key rejected
        with self.assertRaisesRegex(ValueError, "SPKI"):
            mock_responder.create_browser_server(
                host="127.0.0.1",
                port=0,
                browser_cert=str(self.reused_spki_crt),
                browser_key=str(self.browser_key),
                server_cert=str(self.mtls_server_crt),
                server_key=str(self.mtls_server_key),
            )

        # 4. Port collision rejected by CLI
        with self.assertRaises(SystemExit), redirect_stderr(io.StringIO()):
            mock_responder.main(
                [
                    "--port",
                    "8443",
                    "--browser-port",
                    "8443",
                    "--ca-cert",
                    str(self.ca_crt),
                    "--server-cert",
                    str(self.mtls_server_crt),
                    "--server-key",
                    str(self.mtls_server_key),
                    "--browser-cert",
                    str(self.browser_crt),
                    "--browser-key",
                    str(self.browser_key),
                ]
            )

        # 5. Missing browser cert/key rejected
        with self.assertRaises(ValueError):
            mock_responder.create_browser_server(
                host="127.0.0.1",
                port=0,
                browser_cert="",
                browser_key="",
            )

    def test_browser_mock_tls_cert_none_vs_mtls_cert_required(self) -> None:
        self.assertEqual(self.browser_server._ssl_context.verify_mode, ssl.CERT_NONE)
        self.assertEqual(self.browser_server._ssl_context.minimum_version, ssl.TLSVersion.TLSv1_2)
        self.assertEqual(self.browser_server.max_workers, 16)
        self.assertEqual(self.browser_server.connection_timeout, 10.0)

        # Browser listener accepts client without client cert
        status, headers, raw = self._browser_request("GET", "/healthz")
        self.assertEqual(status, 200)
        self._assert_browser_security_headers(headers)
        self.assertEqual(headers.get("content-type"), "application/json; charset=utf-8")
        self.assertEqual(json.loads(raw.decode("utf-8")), {"status": "ok", "mode": "browser-mock"})

        # mTLS listener still rejects missing client cert
        with self.assertRaises((ssl.SSLError, ConnectionResetError, EOFError, OSError)):
            self._request("GET", "/healthz", None, None)

    def test_browser_mock_routes_csp_escaping_and_methods(self) -> None:
        for path, expected_ct in (
            ("/", "text/html; charset=utf-8"),
            ("/index.html", "text/html; charset=utf-8"),
            ("/app.js", "application/javascript; charset=utf-8"),
            ("/app.css", "text/css; charset=utf-8"),
            ("/docs", "text/html; charset=utf-8"),
            ("/form", "text/html; charset=utf-8"),
            ("/table", "text/html; charset=utf-8"),
        ):
            with self.subTest(path=path):
                status, headers, body = self._browser_request("GET", path)
                self.assertEqual(status, 200)
                self._assert_browser_security_headers(headers)
                self.assertEqual(headers.get("content-type"), expected_ct)
                text = body.decode("utf-8")
                if expected_ct.startswith("text/html"):
                    self.assertNotIn("<script>", text.lower())
                    self.assertNotIn("<style>", text.lower())
                    self.assertNotIn("style=", text.lower())

        # /index.html references external assets and route links
        _, _, index_body = self._browser_request("GET", "/index.html?q=1")
        index_html = index_body.decode("utf-8")
        for token in ("/app.js", "/app.css", "/docs", "/form", "/table", "/healthz"):
            self.assertIn(token, index_html)

        # /docs ~8 KiB fixture
        _, _, docs_body = self._browser_request("GET", "/docs")
        self.assertGreaterEqual(len(docs_body), 7000)
        self.assertLessEqual(len(docs_body), 12288)

        # /table 100 rows
        _, _, table_body = self._browser_request("GET", "/table")
        self.assertEqual(table_body.decode("utf-8").count("<tr><td>row-"), 100)

        # POST /form returns HTML-escaped length & SHA-256 summary only (zero raw reflection)
        payload = b"note=%3Cscript%3Ealert(1)%3C%2Fscript%3E&extra=<img src=x onerror=alert(1)>"
        status, headers, body = self._browser_request(
            "POST",
            "/form",
            body=payload,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(status, 200)
        self._assert_browser_security_headers(headers)
        resp_text = body.decode("utf-8")
        self.assertIn(str(len(payload)), resp_text)
        self.assertIn(hashlib.sha256(payload).hexdigest(), resp_text)
        self.assertNotIn("alert(1)", resp_text)
        self.assertNotIn("<script", resp_text.lower())

        # Unknown path -> 404 + Connection: close
        status, headers, _ = self._browser_request("GET", "/nonexistent")
        self.assertEqual(status, 404)
        self._assert_browser_security_headers(headers)
        self.assertEqual(headers.get("connection"), "close")

        # Disallowed methods -> 405 + Connection: close
        for method, path in (("PUT", "/docs"), ("DELETE", "/"), ("POST", "/healthz")):
            with self.subTest(method=method, path=path):
                status, headers, _ = self._browser_request(method, path, body=b"")
                self.assertEqual(status, 405)
                self._assert_browser_security_headers(headers)
                self.assertEqual(headers.get("connection"), "close")

    def test_browser_mock_http_parser_limits_and_path_traversal(self) -> None:
        # 1. Oversized request line (> 4096 bytes) -> 414 + Connection: close
        big_target = "/" + ("a" * 4100)
        status, headers, _ = self._browser_raw_request(
            f"GET {big_target} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".encode("ascii")
        )
        self.assertEqual(status, 414)
        self._assert_browser_security_headers(headers)
        self.assertEqual(headers.get("connection"), "close")

        # 2. Oversized total headers (> 16384 bytes) -> 431 + Connection: close
        big_hdr = "X-Pad: " + ("b" * 16500) + "\r\n"
        status, headers, _ = self._browser_raw_request(
            f"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n{big_hdr}\r\n".encode("ascii")
        )
        self.assertEqual(status, 431)
        self._assert_browser_security_headers(headers)
        self.assertEqual(headers.get("connection"), "close")

        # 3. Header count > 64 -> 431 + Connection: close
        many_hdrs = "".join(f"X-H{i}: v\r\n" for i in range(65))
        status, headers, _ = self._browser_raw_request(
            f"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n{many_hdrs}\r\n".encode("ascii")
        )
        self.assertEqual(status, 431)
        self._assert_browser_security_headers(headers)
        self.assertEqual(headers.get("connection"), "close")

        # 4. Transfer-Encoding rejected (400/501) + Connection: close
        status, headers, _ = self._browser_raw_request(
            b"POST /form HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
        )
        self.assertIn(status, (400, 501))
        self._assert_browser_security_headers(headers)
        self.assertEqual(headers.get("connection"), "close")

        # 5. Duplicate and non-digit Content-Length rejected with 400 + Connection: close
        for cl_hdrs in (
            "Content-Length: 5\r\nContent-Length: 5\r\n",
            "Content-Length: +5\r\n",
            "Content-Length: -1\r\n",
            "Content-Length: 1_0\r\n",
            "Content-Length: abc\r\n",
        ):
            with self.subTest(cl=cl_hdrs):
                status, headers, _ = self._browser_raw_request(
                    f"POST /form HTTP/1.1\r\nHost: 127.0.0.1\r\n{cl_hdrs}\r\n".encode("ascii")
                )
                self.assertEqual(status, 400)
                self._assert_browser_security_headers(headers)
                self.assertEqual(headers.get("connection"), "close")

        # 6. Content-Length > 4096 rejected with 413 BEFORE read() (client sends zero body bytes)
        status, headers, _ = self._browser_raw_request(
            b"POST /form HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 4097\r\n\r\n"
        )
        self.assertEqual(status, 413)
        self._assert_browser_security_headers(headers)
        self.assertEqual(headers.get("connection"), "close")

        # 7. Double-unquote and traversal patterns rejected with 400 + Connection: close
        for bad_path in (
            "/../secret",
            "/%2e%2e/secret",
            "/%252e%252e/secret",
            "/docs%5cfoo",
            "/docs%255cfoo",
            "/docs%00",
        ):
            with self.subTest(bad_path=bad_path):
                status, headers, _ = self._browser_raw_request(
                    f"GET {bad_path} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".encode("ascii")
                )
                self.assertEqual(status, 400)
                self._assert_browser_security_headers(headers)
                self.assertEqual(headers.get("connection"), "close")

    def test_browser_mock_log_message_suppressed_and_standalone_port_zero_works(self) -> None:
        import mock_responder  # type: ignore[import-not-found]

        out_buf = io.StringIO()
        err_buf = io.StringIO()
        stub = object.__new__(mock_responder.BrowserMockHandler)
        with redirect_stdout(out_buf), redirect_stderr(err_buf):
            stub.log_message("%s %s %s", "GET", "/secret-token", "200")
        self.assertEqual(out_buf.getvalue(), "")
        self.assertEqual(err_buf.getvalue(), "")

        # Standalone --port 0 --browser-port <port> boots without --ca-cert/--server-cert/--server-key
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            free_port = int(probe.getsockname()[1])

        proc = subprocess.Popen(
            [
                sys.executable,
                str(MOCK_RESPONDER_PATH),
                "--port",
                "0",
                "--browser-host",
                "127.0.0.1",
                "--browser-port",
                str(free_port),
                "--browser-cert",
                str(self.browser_crt),
                "--browser-key",
                str(self.browser_key),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            ctx = self._browser_client_context()
            deadline = time.monotonic() + 5.0
            ok = False
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    break
                try:
                    conn = http.client.HTTPSConnection("127.0.0.1", free_port, context=ctx, timeout=1)
                    try:
                        conn.request("GET", "/healthz")
                        resp = conn.getresponse()
                        data = resp.read()
                        if resp.status == 200 and json.loads(data.decode("utf-8")).get("mode") == "browser-mock":
                            ok = True
                            break
                    finally:
                        conn.close()
                except OSError:
                    time.sleep(0.05)
            self.assertTrue(ok, "Standalone --port 0 --browser-port server failed to serve /healthz")
        finally:
            proc.terminate()
            stdout_txt, stderr_txt = proc.communicate(timeout=5)
        self.assertEqual(stdout_txt, "")
        self.assertEqual(stderr_txt, "")


if __name__ == "__main__":
    unittest.main()
