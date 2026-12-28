"""Offline mTLS mock responder and secondary clock-calibration endpoint.

Personal project, not for production, as is; not affiliated with the author's
employer or Microsoft. MIT.

Python 3 standard library only (zero third-party dependencies).
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import hashlib
import html
import http.server
import json
import pathlib
import re
import signal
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
MAX_BROWSER_WORKERS = 16
BROWSER_SOCKET_TIMEOUT_SECONDS = 10.0
MAX_BROWSER_REQUEST_LINE_BYTES = 4096
MAX_BROWSER_HEADER_BYTES = 16384
MAX_BROWSER_HEADER_COUNT = 64
MAX_BROWSER_CONTENT_LENGTH = 4096
BROWSER_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; "
    "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; "
    "form-action 'self'; base-uri 'none'"
)
BROWSER_SERVER_HEADER = "AvdBenchmarkSidecar/1.0"
DOC_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
RAW_TRAVERSAL_RE = re.compile(r"(?:\.\.|%2e%2e|%2e\.|\.%2e|\\|%5c|%00)", re.IGNORECASE)
_PEM_CERT_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END CERTIFICATE-----",
    re.ASCII,
)


def _raw_monotonic_ns() -> int:
    """Return unslewed hardware monotonic nanoseconds on Linux, falling back to monotonic_ns()."""
    clock_raw = getattr(time, "CLOCK_MONOTONIC_RAW", None)
    if clock_raw is not None and hasattr(time, "clock_gettime_ns"):
        return time.clock_gettime_ns(clock_raw)
    return time.monotonic_ns()


class DerParseError(ValueError):
    """Raised when DER X.509 certificate data is malformed."""


def _read_tlv_with_raw(data: bytes, offset: int) -> tuple[int, bytes, bytes, int]:
    start = offset
    if offset + 2 > len(data):
        raise DerParseError("Truncated DER TLV.")
    tag, first = data[offset], data[offset + 1]
    offset += 2
    if first == 0x80:
        raise DerParseError("Indefinite DER length disallowed.")
    if first < 0x80:
        length = first
    else:
        n = first & 0x7F
        if n == 0 or n > 4 or offset + n > len(data):
            raise DerParseError("Invalid DER length.")
        length = int.from_bytes(data[offset : offset + n], "big")
        offset += n
    end = offset + length
    if end > len(data):
        raise DerParseError("DER exceeds bounds.")
    return tag, data[offset:end], data[start:end], end


def _read_tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    tag, val, _, end = _read_tlv_with_raw(data, offset)
    return tag, val, end


def _iter_tlvs(data: bytes) -> list[tuple[int, bytes]]:
    items: list[tuple[int, bytes]] = []
    off = 0
    while off < len(data):
        tag, val, off = _read_tlv(data, off)
        items.append((tag, val))
    return items


def extract_certificate_spki_der(der_cert: bytes) -> bytes:
    """Extract SubjectPublicKeyInfo DER TLV bytes from an X.509 DER cert."""
    ctag, cval, cend = _read_tlv(der_cert, 0)
    if ctag != 0x30 or cend != len(der_cert):
        raise DerParseError("Invalid X.509 Certificate SEQUENCE.")
    citems = _iter_tlvs(cval)
    if not citems or citems[0][0] != 0x30:
        raise DerParseError("Missing TBSCertificate.")
    tbs, off = [], 0
    raw_tbs = citems[0][1]
    while off < len(raw_tbs):
        t, _, r, off = _read_tlv_with_raw(raw_tbs, off)
        tbs.append((t, r))
    i = 1 if tbs and tbs[0][0] == 0xA0 else 0
    if len(tbs) <= i + 5 or any(tbs[i + k][0] != exp for k, exp in enumerate((0x02, 0x30, 0x30, 0x30, 0x30, 0x30))):
        raise DerParseError("Unexpected TBSCertificate structure.")
    return tbs[i + 5][1]


def load_pem_certificate_der(cert_path: str) -> bytes:
    """Load the first X.509 certificate DER bytes from a PEM file."""
    p = pathlib.Path(cert_path)
    if not p.is_file():
        raise FileNotFoundError(f"Missing cert: {cert_path}")
    txt = p.read_text(encoding="utf-8")
    if "PRIVATE KEY" in txt.upper():
        raise ValueError(f"Cert contains private key: {cert_path}")
    m = _PEM_CERT_RE.search(txt)
    if not m:
        raise ValueError(f"Invalid PEM cert: {cert_path}")
    return base64.b64decode(re.sub(r"\s+", "", m.group(1)), validate=True)


def verify_distinct_browser_identity(b_cert: str, b_key: str, s_cert: str = "", s_key: str = "") -> None:
    """Fail closed if browser cert/key is missing or shares identity/SPKI with mTLS leaf."""
    if not b_cert or not b_key:
        raise ValueError("--browser-cert and --browser-key are required.")
    bc, bk = pathlib.Path(b_cert), pathlib.Path(b_key)
    if not bc.is_file() or not bk.is_file():
        raise FileNotFoundError("Missing browser cert or key file.")
    b_der = load_pem_certificate_der(b_cert)
    b_spki = extract_certificate_spki_der(b_der)
    b_thumb = hashlib.sha256(b_der).digest()
    if s_key:
        sk = pathlib.Path(s_key)
        if bk.resolve() == sk.resolve() or (sk.is_file() and bk.read_bytes().strip() == sk.read_bytes().strip()):
            raise ValueError("--browser-key must be distinct from --server-key.")
    if s_cert:
        sc = pathlib.Path(s_cert)
        if bc.resolve() == sc.resolve():
            raise ValueError("--browser-cert must be distinct from --server-cert.")
        s_der = load_pem_certificate_der(s_cert)
        if hashlib.sha256(s_der).digest() == b_thumb:
            raise ValueError("--browser-cert thumbprint must differ from --server-cert.")
        if extract_certificate_spki_der(s_der) == b_spki:
            raise ValueError("--browser-cert SPKI must differ from --server-cert.")


def _decode_oid(raw: bytes) -> str:
    if not raw:
        raise DerParseError("Empty DER OID.")
    a0 = raw[0]
    arcs = [2, a0 - 80] if a0 // 40 > 2 else [a0 // 40, a0 % 40]
    val, in_arc = 0, False
    for b in raw[1:]:
        in_arc, val = True, (val << 7) | (b & 0x7F)
        if not (b & 0x80):
            arcs.append(val)
            val, in_arc = 0, False
    if in_arc:
        raise DerParseError("Unterminated DER OID arc.")
    return ".".join(str(a) for a in arcs)


def _parse_eku_extension(ext_bytes: bytes) -> list[str]:
    tag, seq_val, end = _read_tlv(ext_bytes, 0)
    if tag != 0x30 or end != len(ext_bytes):
        raise DerParseError("EKU extension is not a valid SEQUENCE.")
    oids: list[str] = []
    for t, v in _iter_tlvs(seq_val):
        if t != 0x06:
            raise DerParseError("EKU entry is not an OBJECT IDENTIFIER.")
        oids.append(_decode_oid(v))
    return oids


def _parse_san_extension(ext_bytes: bytes) -> tuple[list[str], list[str]]:
    tag, seq_val, end = _read_tlv(ext_bytes, 0)
    if tag != 0x30 or end != len(ext_bytes):
        raise DerParseError("SAN extension is not a valid SEQUENCE.")
    dns = [v.decode("ascii", errors="strict") for t, v in _iter_tlvs(seq_val) if t == 0x82]
    uris = [v.decode("ascii", errors="strict") for t, v in _iter_tlvs(seq_val) if t == 0x86]
    return dns, uris


def extract_x509_extensions(der_cert: bytes) -> dict[str, list[str]]:
    """Extract EKU OIDs and SAN DNS/URI values from a DER-encoded X.509 certificate."""
    ctag, cval, cend = _read_tlv(der_cert, 0)
    if ctag != 0x30 or cend != len(der_cert):
        raise DerParseError("Top-level X.509 Certificate is not a SEQUENCE.")
    citems = _iter_tlvs(cval)
    if not citems or citems[0][0] != 0x30:
        raise DerParseError("Missing TBSCertificate SEQUENCE.")
    eku_oids: list[str] = []
    dns_names: list[str] = []
    uris: list[str] = []
    for tag, val in _iter_tlvs(citems[0][1]):
        if tag != 0xA3:
            continue
        etag, eval_, eend = _read_tlv(val, 0)
        if etag != 0x30 or eend != len(val):
            raise DerParseError("TBSCertificate extensions wrapper is not a SEQUENCE.")
        for ext_tag, ext_val in _iter_tlvs(eval_):
            if ext_tag != 0x30:
                raise DerParseError("Extension entry is not a SEQUENCE.")
            ef = _iter_tlvs(ext_val)
            if len(ef) < 2 or ef[0][0] != 0x06 or ef[-1][0] != 0x04:
                raise DerParseError("Malformed X.509 Extension structure.")
            oid = _decode_oid(ef[0][1])
            if oid == OID_EXT_KEY_USAGE:
                eku_oids.extend(_parse_eku_extension(ef[-1][1]))
            elif oid == OID_SUBJECT_ALT_NAME:
                pd, pu = _parse_san_extension(ef[-1][1])
                dns_names.extend(pd)
                uris.extend(pu)
    return {"eku_oids": eku_oids, "dns_sans": dns_names, "uri_sans": uris}


def verify_client_certificate(der_cert: bytes | None) -> tuple[bool, str | None, str]:
    """Validate client certificate role EKU OIDs, id-kp-clientAuth, and SANs."""
    if not der_cert:
        return False, None, "Missing client certificate."
    try:
        ext = extract_x509_extensions(der_cert)
    except (DerParseError, UnicodeDecodeError) as exc:
        return False, None, f"Invalid X.509 certificate extensions: {exc}"
    ekus = ext["eku_oids"]
    if CLIENT_AUTH_OID not in ekus:
        return False, None, "Client certificate lacks id-kp-clientAuth."
    roles = [ROLE_OID_MAP[o] for o in ekus if o in ROLE_OID_MAP]
    if len(roles) != 1:
        return False, None, "Client certificate must declare exactly one role EKU OID."
    role = roles[0]
    if role not in ALLOWED_CLIENT_ROLES:
        return False, None, f"Client role '{role}' is not authorized as a client."
    dns_sans, uri_sans = ext["dns_sans"], ext["uri_sans"]
    dns_re = re.compile(rf"^{re.escape(role)}\.([a-z0-9][a-z0-9._-]{{2,63}})\.avdbm\.local$", re.IGNORECASE)
    uri_re = re.compile(rf"^urn:avdbm:role:{re.escape(role)}:([a-z0-9][a-z0-9._-]{{2,63}})$", re.IGNORECASE)
    db = {m.group(1).lower() for n in dns_sans if (m := dns_re.match(n))}
    ub = {m.group(1).lower() for u in uri_sans if (m := uri_re.match(u))}
    if not db or not ub or not (db & ub):
        return False, None, f"Client SANs do not match role '{role}' batchId contract."
    for other in set(ROLE_OID_MAP.values()) - {role}:
        if any(n.lower().startswith(f"{other}.") for n in dns_sans) or any(u.lower().startswith(f"urn:avdbm:role:{other}:") for u in uri_sans):
            return False, None, f"Conflicting SAN for role '{other}'."
    return True, role, "ok"


class _MockStateStore:
    def __init__(self) -> None:
        self.lock, self.seq, self.state = threading.Lock(), 0, "Ready"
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
            self.docs[name], self.state = {"name": name, "content": payload}, "Saved"
            return {"status": "saved", "name": name, "bytes": len(payload.encode()), "state": self.state}

    def get_state(self) -> dict[str, object]:
        with self.lock:
            return {"state": self.state, "docCount": len(self.docs)}


class MockResponderHandler(http.server.BaseHTTPRequestHandler):
    """HTTP handler enforcing mTLS role EKU/SAN and bounded mock/clock endpoints."""

    server_version, protocol_version, disable_nagle_algorithm = "AvdBenchmarkSidecar/1.0", "HTTP/1.1", True

    def log_message(self, format: str, *args: object) -> None:
        return

    def _send_json(self, status_code: int, payload: dict[str, object]) -> None:
        body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
        if status_code >= 400:
            self.close_connection = True
        reason = self.responses.get(status_code, ("", ""))[0]
        hdrs = [
            f"{self.protocol_version} {status_code} {reason}",
            f"Server: {self.version_string()}", f"Date: {self.date_time_string()}",
            "Content-Type: application/json; charset=utf-8", f"Content-Length: {len(body)}",
            "Cache-Control: no-store",
        ]
        if status_code >= 400:
            hdrs.append("Connection: close")
        self.wfile.write(("\r\n".join(hdrs) + "\r\n\r\n").encode("latin-1") + body)
        self.wfile.flush()

    def _authorize_client(self) -> str | None:
        conn = self.connection
        if not isinstance(conn, ssl.SSLSocket):
            self._send_json(403, {"error": "mTLS socket required."})
            return None
        ok, role, reason = verify_client_certificate(conn.getpeercert(binary_form=True))
        if not ok or role is None:
            self._send_json(403, {"error": reason})
            return None
        return role

    def _validate_request_path(self) -> str | None:
        raw_path = self.path.split("?", 1)[0]
        if RAW_TRAVERSAL_RE.search(raw_path) or RAW_TRAVERSAL_RE.search(urllib.parse.unquote(raw_path)):
            self._send_json(400, {"error": "Disallowed path traversal or encoding."})
            return None
        return raw_path

    def _extract_doc_name(self, path: str) -> str | None:
        name = path[10:] if path.startswith("/mock/doc/") else ""
        if not DOC_NAME_RE.match(name) or name in {".", ".."}:
            self._send_json(400, {"error": "Invalid mock document name."})
            return None
        return name

    def do_GET(self) -> None:
        recv_ns = _raw_monotonic_ns()
        if (role := self._authorize_client()) is None or (path := self._validate_request_path()) is None:
            return
        store: _MockStateStore = self.server.state_store  # type: ignore[attr-defined]
        if path == "/healthz":
            return self._send_json(200, {"status": "ok", "serverRole": "sidecar", "clientRole": role, "mtlsVerified": True})
        if path == "/clock":
            seq, send_ns = store.next_seq(), _raw_monotonic_ns()
            return self._send_json(200, {"schema": "avdbm-clock-sample/v1", "serverRole": "sidecar", "clientRole": role, "seq": seq, "monotonicNs": send_ns, "monotonicMs": round(send_ns / 1_000_000.0, 6), "serverRecvNs": recv_ns, "serverSendNs": send_ns})
        if path == "/mock/state":
            return self._send_json(200, store.get_state())
        if path.startswith("/mock/doc/"):
            if (doc_name := self._extract_doc_name(path)) is None:
                return
            if (doc := store.get_doc(doc_name)) is None:
                return self._send_json(404, {"error": f"Document '{doc_name}' not found."})
            return self._send_json(200, doc)
        self._send_json(404, {"error": "Not found."})

    def do_POST(self) -> None:
        if self._authorize_client() is None or (path := self._validate_request_path()) is None:
            return
        if not path.startswith("/mock/doc/"):
            return self._send_json(404, {"error": "Not found."})
        if (doc_name := self._extract_doc_name(path)) is None:
            return
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            return self._send_json(400, {"error": "Missing Content-Length header."})
        raw_clean = raw_len.strip()
        if not re.fullmatch(r"[0-9]+", raw_clean):
            return self._send_json(400, {"error": "Invalid Content-Length header."})
        content_len = int(raw_clean)
        if content_len > MAX_DOC_CONTENT_LENGTH:
            return self._send_json(413, {"error": "Payload Too Large."})
        try:
            payload_text = (self.rfile.read(content_len) if content_len > 0 else b"").decode("utf-8")
        except UnicodeDecodeError:
            return self._send_json(400, {"error": "Body must be valid UTF-8."})
        self._send_json(200, self.server.state_store.put_doc(doc_name, payload_text))  # type: ignore[attr-defined]


def _build_browser_docs_html() -> bytes:
    secs = "".join(f"<section id='s{i:02d}'><h2>Section {i:02d}</h2><p>Deterministic VNet-local documentation fixture for Edge scroll and layout rendering without external egress.</p></section>" for i in range(1, 55))
    return f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>Docs</title><link rel='stylesheet' href='/app.css'></head><body><main><h1>Sidecar Docs</h1><nav><a href='/'>Home</a> <a href='/form'>Form</a> <a href='/table'>Table</a></nav>{secs}</main></body></html>".encode()


def _build_browser_table_html() -> bytes:
    rows = "".join(f"<tr><td>row-{i:03d}</td><td>mock</td><td>{(i * 17) % 97 + 10}ms</td><td>ok</td></tr>" for i in range(1, 101))
    return f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>Table</title><link rel='stylesheet' href='/app.css'></head><body><main><h1>Table</h1><nav><a href='/'>Home</a> <a href='/docs'>Docs</a> <a href='/form'>Form</a></nav><table><thead><tr><th>Row</th><th>Cat</th><th>Lat</th><th>State</th></tr></thead><tbody>{rows}</tbody></table></main></body></html>".encode()


_B_IDX = b"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>AVD Mock</title><link rel='stylesheet' href='/app.css'><script src='/app.js' defer></script></head><body><main><h1>AVD Benchmark Browser Mock</h1><p id='app-status'>Loading</p><nav><a href='/docs'>Docs</a> <a href='/form'>Form</a> <a href='/table'>Table</a> <a href='/healthz'>Health</a></nav></main></body></html>"
_B_JS = b'"use strict";document.addEventListener("DOMContentLoaded",function(){var e=document.getElementById("app-status");if(e){e.textContent="Ready (offline self)";}});\n'
_B_CSS = b"body{font-family:sans-serif;margin:2rem}table{border-collapse:collapse;width:100%}th,td{border:1px solid #cbd5e1;padding:4px 8px}\n"
_B_FORM = b"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>Form</title><link rel='stylesheet' href='/app.css'></head><body><main><h1>Form</h1><nav><a href='/'>Home</a> <a href='/docs'>Docs</a> <a href='/table'>Table</a></nav><form method='POST' action='/form'><input id='note' name='note' type='text' maxlength='256'><button type='submit'>Submit</button></form></main></body></html>"
_B_ROUTES: dict[str, tuple[str, bytes]] = {
    "/": ("text/html; charset=utf-8", _B_IDX),
    "/index.html": ("text/html; charset=utf-8", _B_IDX),
    "/app.js": ("application/javascript; charset=utf-8", _B_JS),
    "/app.css": ("text/css; charset=utf-8", _B_CSS),
    "/docs": ("text/html; charset=utf-8", _build_browser_docs_html()),
    "/form": ("text/html; charset=utf-8", _B_FORM),
    "/table": ("text/html; charset=utf-8", _build_browser_table_html()),
    "/healthz": ("application/json; charset=utf-8", b'{"mode":"browser-mock","status":"ok"}'),
}


class BrowserMockHandler(http.server.BaseHTTPRequestHandler):
    """Hardened server-TLS HTTP handler for VNet-local Edge mock routes."""

    server_version = BROWSER_SERVER_HEADER
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True

    def log_message(self, format: str, *args: object) -> None:
        return

    def _send(self, code: int, ctype: str, body: bytes, extra: list[str] | None = None) -> None:
        if code >= 400:
            self.close_connection = True
        hdrs = [
            f"{self.protocol_version} {code} {self.responses.get(code, ('', ''))[0]}",
            f"Server: {BROWSER_SERVER_HEADER}", f"Date: {self.date_time_string()}",
            f"Content-Type: {ctype}", f"Content-Length: {len(body)}",
            f"Content-Security-Policy: {BROWSER_CSP}", "X-Content-Type-Options: nosniff",
            "Cache-Control: no-store", "Referrer-Policy: no-referrer", *(extra or ()),
        ]
        if code >= 400 or self.close_connection:
            hdrs.append("Connection: close")
        self.wfile.write(("\r\n".join(hdrs) + "\r\n\r\n").encode("latin-1") + body)
        self.wfile.flush()

    def _err(self, code: int, msg: str, extra: list[str] | None = None) -> None:
        self.close_connection = True
        self._send(code, "text/html; charset=utf-8", f"<!DOCTYPE html><html><body><h1>{code}</h1><p>{html.escape(msg, quote=True)}</p></body></html>".encode(), extra=extra)

    def _rl(self, limit: int) -> bytes | None:
        try:
            return self.rfile.readline(limit)
        except (TimeoutError, ssl.SSLError, OSError):
            return None

    def handle_one_request(self) -> None:
        self.close_connection = True
        raw_rl = self._rl(MAX_BROWSER_REQUEST_LINE_BYTES + 1)
        if not raw_rl:
            return
        if len(raw_rl) > MAX_BROWSER_REQUEST_LINE_BYTES:
            return self._err(414, "URI Too Long")
        try:
            parts = (raw_rl[:-2] if raw_rl.endswith(b"\r\n") else raw_rl.rstrip(b"\n")).decode("iso-8859-1").split(" ")
        except UnicodeDecodeError:
            return self._err(400, "Bad Request")
        if len(parts) != 3 or not parts[0] or not parts[1] or parts[2] not in ("HTTP/1.0", "HTTP/1.1"):
            return self._err(400, "Bad Request")
        method, raw_target, version = parts
        hdr_bytes, hdr_count, hdrs = 0, 0, {}
        while True:
            line = self._rl(MAX_BROWSER_HEADER_BYTES + 1)
            if not line:
                return self._err(400, "Incomplete headers")
            hdr_bytes += len(line)
            if hdr_bytes > MAX_BROWSER_HEADER_BYTES:
                return self._err(431, "Headers Too Large")
            if line in (b"\r\n", b"\n"):
                break
            if line[:1] in (b" ", b"\t"):
                return self._err(400, "Folded header")
            hdr_count += 1
            if hdr_count > MAX_BROWSER_HEADER_COUNT:
                return self._err(431, "Too many headers")
            try:
                name, sep, val = (line[:-2] if line.endswith(b"\r\n") else line.rstrip(b"\n")).decode("iso-8859-1").partition(":")
            except UnicodeDecodeError:
                return self._err(400, "Bad header")
            if not sep or not name or any(c.isspace() for c in name):
                return self._err(400, "Malformed header")
            hdrs.setdefault(name.lower(), []).append(val.strip())

        ctoks = {t.strip().lower() for v in hdrs.get("connection", []) for t in v.split(",") if t.strip()}
        self.close_connection = ("close" in ctoks) if version == "HTTP/1.1" else ("keep-alive" not in ctoks)
        if "transfer-encoding" in hdrs:
            return self._err(501, "Transfer-Encoding unsupported")
        cl_vals = hdrs.get("content-length", [])
        if len(cl_vals) > 1:
            return self._err(400, "Duplicate Content-Length")
        cl_len = 0
        if cl_vals:
            cl_s = cl_vals[0].strip()
            if not re.fullmatch(r"[0-9]+", cl_s):
                return self._err(400, "Invalid Content-Length")
            cl_len = int(cl_s)
            if cl_len > MAX_BROWSER_CONTENT_LENGTH:
                return self._err(413, "Payload Too Large")
        raw_path = raw_target.split("?", 1)[0]
        once = urllib.parse.unquote(raw_path)
        twice = urllib.parse.unquote(once)
        if any(RAW_TRAVERSAL_RE.search(p) for p in (raw_path, once, twice)):
            return self._err(400, "Disallowed path")
        if method not in ("GET", "POST"):
            return self._err(405, "Method Not Allowed", extra=["Allow: GET, POST"])
        if twice not in _B_ROUTES:
            return self._err(404, "Not Found")
        if twice == "/form" and method == "POST":
            if not cl_vals:
                return self._err(400, "Missing Content-Length")
            try:
                body_bytes = self.rfile.read(cl_len) if cl_len > 0 else b""
            except (TimeoutError, ssl.SSLError, OSError):
                return
            if len(body_bytes) != cl_len:
                return self._err(400, "Truncated body")
            try:
                body_bytes.decode("utf-8")
            except UnicodeDecodeError:
                return self._err(400, "Body must be UTF-8")
            dig = html.escape(hashlib.sha256(body_bytes).hexdigest(), quote=True)
            blen = html.escape(str(len(body_bytes)), quote=True)
            return self._send(200, "text/html; charset=utf-8", f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>Accepted</title><link rel='stylesheet' href='/app.css'></head><body><main><h1>Accepted</h1><p>Bytes: {blen}</p><p>SHA-256: <code>{dig}</code></p></main></body></html>".encode())
        if method != "GET":
            return self._err(405, "Method Not Allowed", extra=["Allow: GET"])
        if cl_len > 0:
            return self._err(400, "GET body disallowed")
        ctype, body = _B_ROUTES[twice]
        return self._send(200, ctype, body)


class BrowserMockServer(http.server.HTTPServer):
    """Bounded-concurrency server-TLS HTTP server for VNet-local Edge mock routes."""

    allow_reuse_address = True

    def __init__(self, server_address: tuple[str, int], browser_cert: str, browser_key: str, max_workers: int = MAX_BROWSER_WORKERS, connection_timeout: float = BROWSER_SOCKET_TIMEOUT_SECONDS) -> None:
        self.max_workers = max_workers
        self.connection_timeout = connection_timeout
        self._ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._ssl_context.minimum_version = ssl.TLSVersion.TLSv1_2
        self._ssl_context.verify_mode = ssl.CERT_NONE
        self._ssl_context.load_cert_chain(certfile=browser_cert, keyfile=browser_key)
        self._executor = concurrent.futures.ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="avdbm-browser")
        self._closing = threading.Event()
        super().__init__(server_address, BrowserMockHandler)

    def handle_error(self, request: object, client_address: object) -> None:
        return

    def _handle_connection(self, request: object, client_address: object) -> None:
        try:
            request.settimeout(self.connection_timeout)  # type: ignore[attr-defined]
            tls_sock = self._ssl_context.wrap_socket(request, server_side=True)  # type: ignore[arg-type]
        except (ssl.SSLError, TimeoutError, OSError):
            return self.shutdown_request(request)  # type: ignore[arg-type]
        try:
            self.finish_request(tls_sock, client_address)
        except (ssl.SSLError, TimeoutError, OSError):
            pass
        finally:
            self.shutdown_request(tls_sock)

    def process_request(self, request: object, client_address: object) -> None:
        if self._closing.is_set():
            return self.shutdown_request(request)  # type: ignore[arg-type]
        try:
            self._executor.submit(self._handle_connection, request, client_address)
        except RuntimeError:
            self.shutdown_request(request)  # type: ignore[arg-type]

    def server_close(self) -> None:
        self._closing.set()
        try:
            super().server_close()
        finally:
            self._executor.shutdown(wait=True)


def create_browser_server(host: str = "0.0.0.0", port: int = 0, browser_cert: str = "", browser_key: str = "", server_cert: str = "", server_key: str = "") -> BrowserMockServer:
    """Create a configured BrowserMockServer after verifying distinct leaf identity."""
    verify_distinct_browser_identity(browser_cert, browser_key, server_cert, server_key)
    return BrowserMockServer((host, port), browser_cert=browser_cert, browser_key=browser_key)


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
    """CLI entrypoint for the mTLS mock sidecar and optional server-TLS browser mock responder."""
    p = argparse.ArgumentParser(description="AVD Benchmark mTLS and browser mock sidecar responder")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8443)
    p.add_argument("--ca-cert", default="")
    p.add_argument("--server-cert", default="")
    p.add_argument("--server-key", default="")
    p.add_argument("--browser-host", default="0.0.0.0")
    p.add_argument("--browser-port", type=int, default=0)
    p.add_argument("--browser-cert", default="")
    p.add_argument("--browser-key", default="")
    args = p.parse_args(argv)
    if not 0 <= args.port <= 65535 or not 0 <= args.browser_port <= 65535:
        p.error("Ports must be in 0..65535.")
    if args.port == 0 and args.browser_port == 0:
        p.error("At least one of --port or --browser-port must be > 0.")
    if args.port > 0 and args.browser_port > 0 and args.port == args.browser_port:
        p.error("--browser-port must not collide with --port.")
    if args.port > 0 and (not args.ca_cert or not args.server_cert or not args.server_key):
        p.error("--ca-cert, --server-cert, and --server-key are required when --port > 0.")

    servers: list[http.server.HTTPServer] = []
    threads: list[threading.Thread] = []
    stop = threading.Event()
    prev_int = signal.getsignal(signal.SIGINT)
    prev_term = signal.getsignal(signal.SIGTERM) if hasattr(signal, "SIGTERM") else None
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, lambda *_: stop.set())
    try:
        if args.port > 0:
            s = create_server(host=args.host, port=args.port, ca_cert=args.ca_cert, server_cert=args.server_cert, server_key=args.server_key)
            servers.append(s)
            threads.append(threading.Thread(target=s.serve_forever, daemon=True))
        if args.browser_port > 0:
            bs = create_browser_server(host=args.browser_host, port=args.browser_port, browser_cert=args.browser_cert, browser_key=args.browser_key, server_cert=args.server_cert, server_key=args.server_key)
            servers.append(bs)
            threads.append(threading.Thread(target=bs.serve_forever, daemon=True))
        for t in threads:
            t.start()
        while not stop.is_set() and any(t.is_alive() for t in threads):
            stop.wait(timeout=0.5)
    finally:
        for s in servers:
            s.shutdown()
        for t in threads:
            t.join(timeout=15.0)
        for s in servers:
            s.server_close()
        signal.signal(signal.SIGINT, prev_int)
        if prev_term is not None and hasattr(signal, "SIGTERM"):
            signal.signal(signal.SIGTERM, prev_term)
    return 0


if __name__ == "__main__":
    sys.exit(main())
