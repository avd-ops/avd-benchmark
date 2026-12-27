"""Offline mTLS mock responder and secondary clock-calibration endpoint.

Personal project, not for production, as is; not affiliated with the author's
employer or Microsoft. MIT.

Python 3 standard library only (zero third-party dependencies).
"""

from __future__ import annotations

import argparse
import http.server
import json
import re
import socketserver
import ssl
import sys
import threading
import time
import urllib.parse

ROLE_OID_MAP = {
    "1.3.6.1.4.1.61111.1.1": "driver",
    "1.3.6.1.4.1.61111.1.2": "sut",
    "1.3.6.1.4.1.61111.1.3": "sidecar",
}
ALLOWED_CLIENT_ROLES = frozenset({"driver", "sut"})
CLIENT_AUTH_OID = "1.3.6.1.5.5.7.3.2"
OID_EXT_KEY_USAGE = "2.5.29.37"
OID_SUBJECT_ALT_NAME = "2.5.29.17"
MAX_DOC_CONTENT_LENGTH = 65536
DOC_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
RAW_TRAVERSAL_RE = re.compile(r"(?:\.\.|%2e%2e|%2e\.|\.%2e|\\|%5c|%00)", re.IGNORECASE)


def _raw_monotonic_ns() -> int:
    """Return unslewed hardware monotonic nanoseconds on Linux, falling back to monotonic_ns()."""
    clock_raw = getattr(time, "CLOCK_MONOTONIC_RAW", None)
    if clock_raw is not None and hasattr(time, "clock_gettime_ns"):
        return time.clock_gettime_ns(clock_raw)
    return time.monotonic_ns()


class DerParseError(ValueError):
    """Raised when DER X.509 certificate data is malformed."""


def _read_tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    if offset >= len(data):
        raise DerParseError("Unexpected end of DER stream.")
    tag = data[offset]
    offset += 1
    if offset >= len(data):
        raise DerParseError("Truncated DER length.")
    first_len = data[offset]
    offset += 1
    if first_len == 0x80:
        raise DerParseError("Indefinite DER length is disallowed.")
    if first_len < 0x80:
        length = first_len
    else:
        num_octets = first_len & 0x7F
        if num_octets == 0 or num_octets > 4 or offset + num_octets > len(data):
            raise DerParseError("Invalid DER long-form length.")
        length = int.from_bytes(data[offset : offset + num_octets], "big")
        offset += num_octets
    if offset + length > len(data):
        raise DerParseError("DER value exceeds buffer bounds.")
    value = data[offset : offset + length]
    return tag, value, offset + length


def _iter_tlvs(data: bytes) -> list[tuple[int, bytes]]:
    items: list[tuple[int, bytes]] = []
    offset = 0
    while offset < len(data):
        tag, val, offset = _read_tlv(data, offset)
        items.append((tag, val))
    return items


def _decode_oid(raw: bytes) -> str:
    if not raw:
        raise DerParseError("Empty DER OID.")
    first = raw[0] // 40
    second = raw[0] % 40
    if first > 2:
        first = 2
        second = raw[0] - 80
    arcs = [first, second]
    val = 0
    in_arc = False
    for byte in raw[1:]:
        in_arc = True
        val = (val << 7) | (byte & 0x7F)
        if (byte & 0x80) == 0:
            arcs.append(val)
            val = 0
            in_arc = False
    if in_arc:
        raise DerParseError("Unterminated DER OID arc.")
    return ".".join(str(a) for a in arcs)


def _parse_eku_extension(ext_bytes: bytes) -> list[str]:
    tag, seq_val, end = _read_tlv(ext_bytes, 0)
    if tag != 0x30 or end != len(ext_bytes):
        raise DerParseError("EKU extension is not a valid SEQUENCE.")
    oids: list[str] = []
    for item_tag, item_val in _iter_tlvs(seq_val):
        if item_tag != 0x06:
            raise DerParseError("EKU entry is not an OBJECT IDENTIFIER.")
        oids.append(_decode_oid(item_val))
    return oids


def _parse_san_extension(ext_bytes: bytes) -> tuple[list[str], list[str]]:
    tag, seq_val, end = _read_tlv(ext_bytes, 0)
    if tag != 0x30 or end != len(ext_bytes):
        raise DerParseError("SAN extension is not a valid SEQUENCE.")
    dns_names: list[str] = []
    uris: list[str] = []
    for item_tag, item_val in _iter_tlvs(seq_val):
        if item_tag == 0x82:
            dns_names.append(item_val.decode("ascii", errors="strict"))
        elif item_tag == 0x86:
            uris.append(item_val.decode("ascii", errors="strict"))
    return dns_names, uris


def extract_x509_extensions(der_cert: bytes) -> dict[str, list[str]]:
    """Extract EKU OIDs and SAN DNS/URI values from a DER-encoded X.509 certificate."""
    cert_tag, cert_val, cert_end = _read_tlv(der_cert, 0)
    if cert_tag != 0x30 or cert_end != len(der_cert):
        raise DerParseError("Top-level X.509 Certificate is not a SEQUENCE.")
    cert_items = _iter_tlvs(cert_val)
    if not cert_items or cert_items[0][0] != 0x30:
        raise DerParseError("Missing TBSCertificate SEQUENCE.")

    tbs_items = _iter_tlvs(cert_items[0][1])
    eku_oids: list[str] = []
    dns_names: list[str] = []
    uris: list[str] = []

    for tag, val in tbs_items:
        if tag == 0xA3:
            ext_seq_tag, ext_seq_val, ext_seq_end = _read_tlv(val, 0)
            if ext_seq_tag != 0x30 or ext_seq_end != len(val):
                raise DerParseError("TBSCertificate extensions wrapper is not a SEQUENCE.")
            for ext_tag, ext_val in _iter_tlvs(ext_seq_val):
                if ext_tag != 0x30:
                    raise DerParseError("Extension entry is not a SEQUENCE.")
                ext_fields = _iter_tlvs(ext_val)
                if len(ext_fields) < 2 or ext_fields[0][0] != 0x06:
                    raise DerParseError("Malformed X.509 Extension structure.")
                ext_oid = _decode_oid(ext_fields[0][1])
                octet_field = ext_fields[-1]
                if octet_field[0] != 0x04:
                    raise DerParseError("Extension extnValue is not an OCTET STRING.")
                if ext_oid == OID_EXT_KEY_USAGE:
                    eku_oids.extend(_parse_eku_extension(octet_field[1]))
                elif ext_oid == OID_SUBJECT_ALT_NAME:
                    parsed_dns, parsed_uris = _parse_san_extension(octet_field[1])
                    dns_names.extend(parsed_dns)
                    uris.extend(parsed_uris)

    return {
        "eku_oids": eku_oids,
        "dns_sans": dns_names,
        "uri_sans": uris,
    }


def verify_client_certificate(der_cert: bytes | None) -> tuple[bool, str | None, str]:
    """Validate client certificate role EKU OIDs, id-kp-clientAuth, and SANs."""
    if not der_cert:
        return False, None, "Missing client certificate."
    try:
        ext = extract_x509_extensions(der_cert)
    except (DerParseError, UnicodeDecodeError) as exc:
        return False, None, f"Invalid X.509 certificate extensions: {exc}"

    eku_oids = ext["eku_oids"]
    if CLIENT_AUTH_OID not in eku_oids:
        return False, None, "Client certificate lacks id-kp-clientAuth (1.3.6.1.5.5.7.3.2)."

    matched_roles = [ROLE_OID_MAP[oid] for oid in eku_oids if oid in ROLE_OID_MAP]
    if len(matched_roles) != 1:
        return False, None, "Client certificate must declare exactly one role EKU OID."

    role = matched_roles[0]
    if role not in ALLOWED_CLIENT_ROLES:
        return False, None, f"Client role '{role}' is not authorized as a client."

    dns_sans = ext["dns_sans"]
    uri_sans = ext["uri_sans"]
    dns_re = re.compile(rf"^{re.escape(role)}\.([a-z0-9][a-z0-9._-]{{2,63}})\.avdbm\.local$", re.IGNORECASE)
    uri_re = re.compile(rf"^urn:avdbm:role:{re.escape(role)}:([a-z0-9][a-z0-9._-]{{2,63}})$", re.IGNORECASE)

    dns_batches = {m.group(1).lower() for name in dns_sans if (m := dns_re.match(name))}
    uri_batches = {m.group(1).lower() for uri in uri_sans if (m := uri_re.match(uri))}
    if not dns_batches or not uri_batches or not (dns_batches & uri_batches):
        return False, None, f"Client certificate SANs do not match role '{role}' batchId contract."

    other_roles = set(ROLE_OID_MAP.values()) - {role}
    for other in other_roles:
        if any(name.lower().startswith(f"{other}.") for name in dns_sans):
            return False, None, f"Conflicting DNS SAN for role '{other}'."
        if any(uri.lower().startswith(f"urn:avdbm:role:{other}:") for uri in uri_sans):
            return False, None, f"Conflicting URI SAN for role '{other}'."

    return True, role, "ok"


class _MockStateStore:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.seq = 0
        self.state = "Ready"
        self.docs: dict[str, dict[str, object]] = {
            "default": {"name": "default", "content": "ok"},
            "fixture": {"name": "fixture", "content": "initial"},
            "sample.txt": {"name": "sample.txt", "content": "avdbm-sidecar-sample"},
        }

    def next_seq(self) -> int:
        with self.lock:
            self.seq += 1
            return self.seq

    def get_doc(self, name: str) -> dict[str, object] | None:
        with self.lock:
            doc = self.docs.get(name)
            return dict(doc) if doc is not None else None

    def put_doc(self, name: str, payload: str) -> dict[str, object]:
        with self.lock:
            self.docs[name] = {"name": name, "content": payload}
            self.state = "Saved"
            return {
                "status": "saved",
                "name": name,
                "bytes": len(payload.encode("utf-8")),
                "state": self.state,
            }

    def get_state(self) -> dict[str, object]:
        with self.lock:
            return {"state": self.state, "docCount": len(self.docs)}


class MockResponderHandler(http.server.BaseHTTPRequestHandler):
    """HTTP handler enforcing mTLS role EKU/SAN and bounded mock/clock endpoints."""

    server_version = "AvdBenchmarkSidecar/1.0"
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True

    def log_message(self, format: str, *args: object) -> None:
        return

    def _send_json(self, status_code: int, payload: dict[str, object]) -> None:
        body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        if status_code >= 400:
            self.close_connection = True
        reason = self.responses.get(status_code, ("", ""))[0]
        header_lines = [
            f"{self.protocol_version} {status_code} {reason}",
            f"Server: {self.version_string()}",
            f"Date: {self.date_time_string()}",
            "Content-Type: application/json; charset=utf-8",
            f"Content-Length: {len(body)}",
            "Cache-Control: no-store",
        ]
        if status_code >= 400:
            header_lines.append("Connection: close")
        response_bytes = ("\r\n".join(header_lines) + "\r\n\r\n").encode("latin-1") + body
        self.wfile.write(response_bytes)
        self.wfile.flush()

    def _authorize_client(self) -> str | None:
        conn = self.connection
        if not isinstance(conn, ssl.SSLSocket):
            self._send_json(403, {"error": "mTLS socket required."})
            return None
        der_cert = conn.getpeercert(binary_form=True)
        ok, role, reason = verify_client_certificate(der_cert)
        if not ok or role is None:
            self._send_json(403, {"error": reason})
            return None
        return role

    def _validate_request_path(self) -> str | None:
        raw_path = self.path.split("?", 1)[0]
        decoded_path = urllib.parse.unquote(raw_path)
        if RAW_TRAVERSAL_RE.search(raw_path) or RAW_TRAVERSAL_RE.search(decoded_path):
            self._send_json(400, {"error": "Disallowed path traversal or encoding."})
            return None
        return raw_path

    def _extract_doc_name(self, path: str) -> str | None:
        prefix = "/mock/doc/"
        if not path.startswith(prefix):
            return None
        name = path[len(prefix) :]
        if not DOC_NAME_RE.match(name) or name in {".", ".."}:
            self._send_json(400, {"error": "Invalid mock document name."})
            return None
        return name

    def do_GET(self) -> None:
        recv_ns = _raw_monotonic_ns()
        role = self._authorize_client()
        if role is None:
            return
        path = self._validate_request_path()
        if path is None:
            return

        store: _MockStateStore = self.server.state_store  # type: ignore[attr-defined]
        if path == "/healthz":
            self._send_json(
                200,
                {
                    "status": "ok",
                    "serverRole": "sidecar",
                    "clientRole": role,
                    "mtlsVerified": True,
                },
            )
            return

        if path == "/clock":
            seq = store.next_seq()
            send_ns = _raw_monotonic_ns()
            self._send_json(
                200,
                {
                    "schema": "avdbm-clock-sample/v1",
                    "serverRole": "sidecar",
                    "clientRole": role,
                    "seq": seq,
                    "monotonicNs": send_ns,
                    "monotonicMs": round(send_ns / 1_000_000.0, 6),
                    "serverRecvNs": recv_ns,
                    "serverSendNs": send_ns,
                },
            )
            return

        if path == "/mock/state":
            self._send_json(200, store.get_state())
            return

        if path.startswith("/mock/doc/"):
            doc_name = self._extract_doc_name(path)
            if doc_name is None:
                return
            doc = store.get_doc(doc_name)
            if doc is None:
                self._send_json(404, {"error": f"Document '{doc_name}' not found."})
                return
            self._send_json(200, doc)
            return

        self._send_json(404, {"error": "Not found."})

    def do_POST(self) -> None:
        role = self._authorize_client()
        if role is None:
            return
        path = self._validate_request_path()
        if path is None:
            return
        if not path.startswith("/mock/doc/"):
            self._send_json(404, {"error": "Not found."})
            return
        doc_name = self._extract_doc_name(path)
        if doc_name is None:
            return

        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            self._send_json(400, {"error": "Missing Content-Length header."})
            return
        raw_len_clean = raw_len.strip()
        if not re.fullmatch(r"[0-9]+", raw_len_clean):
            self._send_json(400, {"error": "Invalid Content-Length header."})
            return
        content_len = int(raw_len_clean)
        if content_len > MAX_DOC_CONTENT_LENGTH:
            self._send_json(413, {"error": "Payload Too Large."})
            return

        body_bytes = self.rfile.read(content_len) if content_len > 0 else b""
        try:
            payload_text = body_bytes.decode("utf-8")
        except UnicodeDecodeError:
            self._send_json(400, {"error": "Body must be valid UTF-8."})
            return

        store: _MockStateStore = self.server.state_store  # type: ignore[attr-defined]
        result = store.put_doc(doc_name, payload_text)
        self._send_json(200, result)


class MockResponderServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    """Threaded HTTPS mTLS server for sidecar mock and clock-calibration endpoints."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        ca_cert: str,
        server_cert: str,
        server_key: str,
    ) -> None:
        self.state_store = _MockStateStore()
        super().__init__(server_address, MockResponderHandler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cafile=ca_cert)
        ctx.load_cert_chain(certfile=server_cert, keyfile=server_key)
        self.socket = ctx.wrap_socket(self.socket, server_side=True)


def create_server(
    host: str = "127.0.0.1",
    port: int = 0,
    ca_cert: str = "",
    server_cert: str = "",
    server_key: str = "",
) -> MockResponderServer:
    """Create a configured MockResponderServer instance."""
    return MockResponderServer((host, port), ca_cert=ca_cert, server_cert=server_cert, server_key=server_key)


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for the mTLS mock sidecar responder."""
    parser = argparse.ArgumentParser(description="AVD Benchmark mTLS mock sidecar responder")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host address")
    parser.add_argument("--port", type=int, default=8443, help="Bind TCP port")
    parser.add_argument("--ca-cert", required=True, help="Path to batch root CA certificate PEM")
    parser.add_argument("--server-cert", required=True, help="Path to sidecar server certificate PEM")
    parser.add_argument("--server-key", required=True, help="Path to sidecar server private key PEM")
    args = parser.parse_args(argv)

    server = create_server(
        host=args.host,
        port=args.port,
        ca_cert=args.ca_cert,
        server_cert=args.server_cert,
        server_key=args.server_key,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
