"""A passive-by-default HTTPS CONNECT tunnel proxy with opt-in TLS interception."""

from __future__ import annotations

import argparse
import gzip
import http.client
import os
import select
import socket
import ssl
import threading
import time
import zlib
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from http_proxy import make_dashboard_handler as make_http_dashboard_handler

try:
    import brotli
except ImportError:
    brotli = None
try:
    import zstandard as zstd
except ImportError:
    zstd = None

MAX_RECORDS = 500
REDACTED_HEADERS = {"authorization", "cookie", "proxy-authorization", "set-cookie"}
MAX_BODY_SIZE = 10 * 1024 * 1024
BODY_PREVIEW_SIZE = 64 * 1024
CA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ca")
CA_CERT_PATH = os.path.join(CA_DIR, "ca.pem")
CA_KEY_PATH = os.path.join(CA_DIR, "ca.key")
LEAF_DIR = os.path.join(CA_DIR, "leaves")


# --------------------------------------------------------------------------- helpers
def _decompress(data: bytes, encoding: str) -> bytes:
    """Best-effort decode of Content-Encoding. Returns data unchanged on failure."""
    encoding = (encoding or "").lower().strip()
    if not data or encoding in ("", "identity"):
        return data
    try:
        if encoding == "gzip":
            return gzip.decompress(data)
        if encoding == "deflate":
            try:
                return zlib.decompress(data)
            except zlib.error:
                return zlib.decompress(data, -zlib.MAX_WBITS)
        if encoding == "br" and brotli is not None:
            return brotli.decompress(data)
        if encoding == "zstd" and zstd is not None:
            return zstd.ZstdDecompressor().decompress(data, max_output_size=MAX_BODY_SIZE)
    except Exception:
        return data
    return data


def _looks_binary(data: bytes) -> bool:
    """Cheap heuristic: NUL bytes or a low ratio of text bytes => binary."""
    if not data:
        return False
    sample = data[:4096]
    if b"\x00" in sample:
        return True
    text_chars = sum(1 for b in sample if 9 <= b <= 13 or 32 <= b <= 126 or b >= 128)
    return text_chars / len(sample) < 0.85


def _preview_body(raw: bytes, content_encoding: str, content_type: str) -> str:
    """Return a human-readable preview string for the dashboard."""
    decoded = _decompress(raw, content_encoding)

    ctype = (content_type or "").lower()
    if _looks_binary(decoded) or ctype.startswith((
        "image/", "audio/", "video/", "font/",
        "application/octet-stream", "application/pdf",
        "application/zip", "application/x-protobuf",
    )):
        kind = content_type.split(";")[0].strip() or "binary"
        note = f", {len(decoded)} after {content_encoding} decode" \
            if content_encoding and content_encoding.lower() not in ("", "identity") else ""
        return f"[binary {kind}, {len(raw)} bytes{note}]"

    text = decoded[:BODY_PREVIEW_SIZE].decode("utf-8", errors="replace")
    if len(decoded) > BODY_PREVIEW_SIZE:
        text += "\n… preview truncated …"
    if content_encoding and content_encoding.lower() not in ("", "identity"):
        text = f"[decoded from {content_encoding}]\n" + text
    return text


# --------------------------------------------------------------------------- store
class TunnelStore:
    def __init__(self) -> None:
        self._records: list[dict] = []
        self._lock = threading.Lock()
        self._next_id = 1

    def add(self, record: dict) -> dict:
        with self._lock:
            record["id"] = self._next_id
            record["time"] = time.strftime("%H:%M:%S")
            self._next_id += 1
            record.setdefault("request_headers", [])
            record.setdefault("response_headers", [])
            record.setdefault("request_body", "")
            record.setdefault("response_body", "")
            record.setdefault("request_bytes", 0)
            record.setdefault("response_bytes", 0)
            record.setdefault("intercepted", False)
            record.setdefault("note", "")
            self._records.append(record)
            del self._records[:-MAX_RECORDS]
            return dict(record)

    def list(self) -> list[dict]:
        with self._lock:
            return [dict(record) for record in reversed(self._records)]

    def clear(self) -> None:
        with self._lock:
            self._records.clear()


# --------------------------------------------------------------------------- CA
class CertAuthority:
    """Lazily generates a root CA and mints per-host leaf certs on demand."""

    def __init__(self, cert_path: str = CA_CERT_PATH, key_path: str = CA_KEY_PATH) -> None:
        self._cert_path = cert_path
        self._key_path = key_path
        self._lock = threading.Lock()
        self._leaf_cache: dict[str, tuple[str, str]] = {}
        os.makedirs(os.path.dirname(cert_path), exist_ok=True)
        os.makedirs(LEAF_DIR, exist_ok=True)
        self._ca_cert, self._ca_key = self._load_or_create_ca()

    @property
    def cert_path(self) -> str:
        return self._cert_path

    def _load_or_create_ca(self) -> tuple[x509.Certificate, rsa.RSAPrivateKey]:
        if os.path.exists(self._cert_path) and os.path.exists(self._key_path):
            with open(self._cert_path, "rb") as fh:
                ca_cert = x509.load_pem_x509_certificate(fh.read())
            with open(self._key_path, "rb") as fh:
                ca_key = serialization.load_pem_private_key(fh.read(), password=None)
            return ca_cert, ca_key  # type: ignore[return-value]

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, "Traffic Officer Local CA"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Traffic Officer"),
        ])
        now = datetime.now(timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True, content_commitment=False,
                    key_encipherment=False, data_encipherment=False,
                    key_agreement=False, key_cert_sign=True, crl_sign=True,
                    encipher_only=False, decipher_only=False,
                ),
                critical=True,
            )
            .sign(key, hashes.SHA256())
        )
        with open(self._cert_path, "wb") as fh:
            fh.write(cert.public_bytes(serialization.Encoding.PEM))
        with open(self._key_path, "wb") as fh:
            fh.write(key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            ))
        try:
            os.chmod(self._key_path, 0o600)
        except OSError:
            pass
        print(f"[CA] generated root CA at {self._cert_path}")
        return cert, key

    def leaf_for(self, hostname: str) -> tuple[str, str]:
        """Return (cert_path, key_path) for ``hostname``, cached on disk."""
        with self._lock:
            cached = self._leaf_cache.get(hostname)
            if cached is not None:
                return cached

            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            now = datetime.now(timezone.utc)
            subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)])
            san_names = [x509.DNSName(hostname)]
            cert = (
                x509.CertificateBuilder()
                .subject_name(subject)
                .issuer_name(self._ca_cert.subject)
                .public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(days=1))
                .not_valid_after(now + timedelta(days=397))
                .add_extension(x509.SubjectAlternativeName(san_names), critical=False)
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(
                    x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]),
                    critical=False,
                )
                .sign(self._ca_key, hashes.SHA256())
            )
            safe = hostname.replace("*", "_wildcard_").replace("/", "_")
            cert_path = os.path.join(LEAF_DIR, f"{safe}.crt")
            key_path = os.path.join(LEAF_DIR, f"{safe}.key")
            with open(cert_path, "wb") as fh:
                fh.write(cert.public_bytes(serialization.Encoding.PEM))
            with open(key_path, "wb") as fh:
                fh.write(key.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.TraditionalOpenSSL,
                    encryption_algorithm=serialization.NoEncryption(),
                ))
            self._leaf_cache[hostname] = (cert_path, key_path)
            return cert_path, key_path

    def ca_cert_pem(self) -> bytes:
        return self._ca_cert.public_bytes(serialization.Encoding.PEM)


# --------------------------------------------------------------------------- handler
class HttpsProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    store: TunnelStore
    ca: CertAuthority
    intercept_hosts: set[str] | None = None  # None => intercept everything

    def log_message(self, _format: str, *args: object) -> None:
        pass

    # ------------------------------------------------------------------ HTTP
    def _proxy_http(self) -> None:
        url = urlsplit(self.path)
        if url.scheme:
            if url.scheme.lower() != "http" or not url.hostname:
                self._respond_error(400, "Only HTTP requests can use this endpoint")
                return
            host = url.hostname
            port = url.port or 80
            path = url.path or "/"
            if url.query:
                path += "?" + url.query
        else:
            host_header = self.headers.get("Host", "")
            if not host_header:
                self._respond_error(400, "Missing Host header")
                return
            host, separator, port_text = host_header.rpartition(":")
            if not separator:
                host = host_header
                port = 80
            else:
                try:
                    port = int(port_text)
                except ValueError:
                    self._respond_error(400, "Invalid Host header")
                    return
            path = self.path

        try:
            body_size = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._respond_error(400, "Invalid Content-Length")
            return
        if body_size < 0 or body_size > MAX_BODY_SIZE:
            self._respond_error(413 if body_size > MAX_BODY_SIZE else 400,
                                "Request body exceeds the 10 MiB limit"
                                if body_size > MAX_BODY_SIZE
                                else "Invalid Content-Length")
            return

        raw_body = self.rfile.read(body_size) if body_size else b""
        request_headers = list(self.headers.items())
        connection = http.client.HTTPConnection(host, port, timeout=15)
        try:
            connection.request(
                self.command, path,
                body=raw_body if raw_body else None,
                headers=dict(request_headers),
            )
            response = connection.getresponse()
            self._forward_response(response, raw_body, request_headers,
                                   self.path if url.scheme else f"http://{host}{path}")
        except (OSError, http.client.HTTPException) as error:
            self._respond_error(502, f"Unable to complete the upstream request: {error}")
        finally:
            connection.close()
            self.close_connection = True

    do_GET = _proxy_http
    do_POST = _proxy_http
    do_PUT = _proxy_http
    do_PATCH = _proxy_http
    do_DELETE = _proxy_http
    do_OPTIONS = _proxy_http
    do_HEAD = _proxy_http

    def _forward_response(self, response, raw_body, request_headers, url,
                          *, extra_note: str = "", intercepted: bool = False) -> None:
        response_headers = response.getheaders()
        self.send_response(response.status, response.reason)
        for name, value in response_headers:
            if name.lower() not in {"connection", "transfer-encoding"}:
                self.send_header(name, value)
        self.send_header("Connection", "close")
        self.end_headers()

        # Collect (capped) while forwarding so we can decode for the preview.
        collected = bytearray()
        response_bytes = 0
        while True:
            chunk = response.read(65536)
            if not chunk:
                break
            response_bytes += len(chunk)
            if len(collected) < MAX_BODY_SIZE:
                collected.extend(chunk[: MAX_BODY_SIZE - len(collected)])
            self.wfile.write(chunk)

        req_hdrs = {n.lower(): v for n, v in request_headers}
        resp_hdrs = {n.lower(): v for n, v in response_headers}
        request_body = _preview_body(
            raw_body,
            req_hdrs.get("content-encoding", ""),
            req_hdrs.get("content-type", ""),
        )
        response_body = _preview_body(
            bytes(collected),
            resp_hdrs.get("content-encoding", ""),
            resp_hdrs.get("content-type", ""),
        )

        def _safe(headers):
            return [(n, "[redacted]" if n.lower() in REDACTED_HEADERS else v)
                    for n, v in headers]

        self.store.add({
            "method": self.command, "url": url, "status": response.status,
            "request_headers": _safe(request_headers),
            "response_headers": _safe(response_headers),
            "request_body": request_body, "response_body": response_body,
            "request_bytes": len(raw_body), "response_bytes": response_bytes,
            "intercepted": intercepted, "note": extra_note,
        })

    # ---------------------------------------------------------------- CONNECT
    def do_CONNECT(self) -> None:
        host, separator, port_text = self.path.rpartition(":")
        if not separator or not host:
            self._respond_error(400, "CONNECT requires a host and port")
            return
        host = host.strip("[]")
        try:
            port = int(port_text)
            if not 1 <= port <= 65535:
                raise ValueError("Port outside range")
        except ValueError:
            self._respond_error(400, "Invalid CONNECT port")
            return

        should_intercept = (
            self.intercept_hosts is None or host in self.intercept_hosts
        )
        if not should_intercept:
            self._blind_tunnel(host, port)
            return

        try:
            upstream = socket.create_connection((host, port), timeout=10)
        except OSError:
            self._respond_error(502, "Unable to connect to the requested host")
            return

        self.send_response(200, "Connection Established")
        self.end_headers()
        self.wfile.flush()
        self.close_connection = True

        try:
            self._intercept_tls(upstream, host, port)
        except (ssl.SSLError, OSError, http.client.HTTPException) as error:
            self.store.add({
                "method": "CONNECT", "url": self.path, "status": 200,
                "request_headers": [], "response_headers": [],
                "note": f"Interception failed: {error}", "intercepted": True,
            })
        finally:
            try:
                upstream.close()
            except OSError:
                pass

    def _blind_tunnel(self, host: str, port: int) -> None:
        try:
            upstream = socket.create_connection((host, port), timeout=10)
        except OSError:
            self._respond_error(502, "Unable to connect to the requested host")
            return

        request_headers = [
            (name, "[redacted]" if name.lower() in REDACTED_HEADERS else value)
            for name, value in self.headers.items()
        ]
        self.send_response(200, "Connection Established")
        self.end_headers()
        self.wfile.flush()
        self.store.add({
            "method": "CONNECT", "url": self.path, "status": 200,
            "request_headers": request_headers, "response_headers": [],
            "note": "Passthrough tunnel; contents are not decrypted.",
            "intercepted": False,
        })

        self.close_connection = True
        self.connection.setblocking(False)
        upstream.setblocking(False)
        sockets = (self.connection, upstream)
        try:
            while True:
                readable, _, exceptional = select.select(sockets, [], sockets, 60)
                if exceptional or not readable:
                    break
                for source in readable:
                    destination = upstream if source is self.connection else self.connection
                    try:
                        chunk = source.recv(65536)
                    except OSError:
                        return
                    if not chunk:
                        return
                    destination.sendall(chunk)
        except OSError:
            pass
        finally:
            upstream.close()

    def _intercept_tls(self, upstream: socket.socket, host: str, port: int) -> None:
        """TLS-intercept: present a leaf cert to the client, then parse HTTP inside."""
        server_ctx = self._make_server_ctx(host)
        try:
            client_tls = server_ctx.wrap_socket(self.connection, server_side=True)
        except (ssl.SSLError, OSError):
            return

        client_tls.settimeout(15)

        reader = client_tls.makefile("rb", buffering=0)
        try:
            request_line = reader.readline(65536)
        except OSError:
            return
        if not request_line:
            return

        looks_like_http = False
        method = target = ""
        try:
            parts = request_line.decode("latin-1").rstrip("\r\n").split(" ", 2)
            if len(parts) == 3 and parts[2].startswith("HTTP/"):
                method, target, _version = parts
                looks_like_http = True
        except (UnicodeDecodeError, ValueError):
            pass

        # h2 preface or nested CONNECT are not parseable as HTTP/1.x — passthrough.
        if not looks_like_http or method in {"PRI", "CONNECT"}:
            self._pipe_decrypted(client_tls, upstream, host, port, prefix=request_line)
            return

        headers: list[tuple[str, str]] = []
        while True:
            line = reader.readline(65536)
            if not line or line in (b"\r\n", b"\n"):
                break
            name, _, value = line.decode("latin-1").partition(":")
            headers.append((name.strip(), value.strip()))
        try:
            body_size = int(
                dict((n.lower(), v) for n, v in headers).get("content-length", "0")
            )
        except ValueError:
            body_size = 0
        if body_size < 0 or body_size > MAX_BODY_SIZE:
            return
        raw_body = reader.read(body_size) if body_size else b""

        upstream_ctx = ssl.create_default_context()
        try:
            tls_upstream = upstream_ctx.wrap_socket(upstream, server_hostname=host)
        except ssl.SSLError as error:
            self.store.add({
                "method": method, "url": f"https://{host}{target}", "status": 0,
                "request_headers": headers, "response_headers": [],
                "note": f"Upstream TLS error: {error}", "intercepted": True,
            })
            return

        conn = http.client.HTTPConnection(host, port, timeout=15)
        conn.sock = tls_upstream
        try:
            conn.request(method, target, body=raw_body if raw_body else None,
                         headers=dict(headers))
            response = conn.getresponse()

            response_headers = response.getheaders()
            wire = f"HTTP/1.1 {response.status} {response.reason}\r\n".encode("latin-1")
            for name, value in response_headers:
                if name.lower() in {"connection", "transfer-encoding"}:
                    continue
                wire += f"{name}: {value}\r\n".encode("latin-1")
            wire += b"Connection: close\r\n\r\n"
            client_tls.sendall(wire)

            # Collect (capped) while forwarding so we can decode for the preview.
            collected = bytearray()
            response_bytes = 0
            while True:
                chunk = response.read(65536)
                if not chunk:
                    break
                response_bytes += len(chunk)
                if len(collected) < MAX_BODY_SIZE:
                    collected.extend(chunk[: MAX_BODY_SIZE - len(collected)])
                client_tls.sendall(chunk)

            req_hdrs = {n.lower(): v for n, v in headers}
            resp_hdrs = {n.lower(): v for n, v in response_headers}
            request_body = _preview_body(
                raw_body,
                req_hdrs.get("content-encoding", ""),
                req_hdrs.get("content-type", ""),
            )
            response_body = _preview_body(
                bytes(collected),
                resp_hdrs.get("content-encoding", ""),
                resp_hdrs.get("content-type", ""),
            )

            def _safe(hdrs):
                return [(n, "[redacted]" if n.lower() in REDACTED_HEADERS else v)
                        for n, v in hdrs]

            self.store.add({
                "method": method, "url": f"https://{host}{target}",
                "status": response.status,
                "request_headers": _safe(headers),
                "response_headers": _safe(response_headers),
                "request_body": request_body,
                "response_body": response_body,
                "request_bytes": len(raw_body),
                "response_bytes": response_bytes,
                "intercepted": True,
                "note": "",
            })
        finally:
            for sock in (tls_upstream, client_tls):
                try:
                    sock.close()
                except OSError:
                    pass

    def _make_server_ctx(self, host: str) -> ssl.SSLContext:
        cert_path, key_path = self.ca.leaf_for(host)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_alpn_protocols(["http/1.1"])
        ctx.load_cert_chain(cert_path, key_path)
        return ctx

    def _pipe_decrypted(self, client_tls: ssl.SSLSocket, upstream: socket.socket,
                        host: str, port: int, prefix: bytes = b"") -> None:
        """Blind-pipe the decrypted client stream to a TLS upstream."""
        try:
            upstream_tls_ctx = ssl.create_default_context()
            upstream_tls = upstream_tls_ctx.wrap_socket(upstream, server_hostname=host)
        except ssl.SSLError:
            return

        if prefix:
            try:
                upstream_tls.sendall(prefix)
            except OSError:
                return

        sockets = (client_tls, upstream_tls)
        try:
            while True:
                readable, _, exceptional = select.select(sockets, [], sockets, 60)
                if exceptional or not readable:
                    break
                for source in readable:
                    destination = upstream_tls if source is client_tls else client_tls
                    try:
                        chunk = source.recv(65536)
                    except OSError:
                        return
                    if not chunk:
                        return
                    destination.sendall(chunk)
        except OSError:
            pass
        finally:
            try:
                upstream_tls.close()
            except OSError:
                pass

    # ---------------------------------------------------------------- helpers
    def _respond_error(self, status: int, message: str) -> None:
        body = message.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True


# --------------------------------------------------------------------------- main
def main() -> None:
    parser = argparse.ArgumentParser(description="HTTPS tunnel proxy with opt-in TLS interception")
    parser.add_argument("--proxy-host", default="127.0.0.1")
    parser.add_argument("--proxy-port", type=int, default=8080)
    parser.add_argument("--dashboard-host", default="127.0.0.1")
    parser.add_argument("--dashboard-port", type=int, default=8002)
    parser.add_argument("--intercept-all", action="store_true",
                        help="Intercept every CONNECT host (default: passthrough)")
    parser.add_argument("--intercept-host", action="append", default=[],
                        help="Intercept only this host; repeatable.")
    parser.add_argument("--print-ca", action="store_true",
                        help="Print the CA PEM path and exit")
    args = parser.parse_args()

    ca = CertAuthority()
    if args.print_ca:
        print(ca.cert_path)
        return

    store = TunnelStore()
    if args.intercept_all:
        intercept_hosts = None
    else:
        intercept_hosts = set(args.intercept_host) or None

    proxy_handler = type("BoundHttpsProxyHandler", (HttpsProxyHandler,), {
        "store": store, "ca": ca, "intercept_hosts": intercept_hosts,
    })
    proxy_server = ThreadingHTTPServer((args.proxy_host, args.proxy_port), proxy_handler)
    dashboard_server = ThreadingHTTPServer(
        (args.dashboard_host, args.dashboard_port),
        make_http_dashboard_handler(store),
    )
    print(f"HTTPS proxy listening at {args.proxy_host}:{args.proxy_port}")
    print(f"Root CA: {ca.cert_path}  (install into browser/OS trust store)")
    print(f"Dashboard at http://{args.dashboard_host}:{args.dashboard_port}")
    if intercept_hosts is None:
        print("Mode: intercept ALL CONNECT hosts")
    elif intercept_hosts:
        print(f"Mode: intercept {sorted(intercept_hosts)}; passthrough everything else")
    else:
        print("Mode: passthrough only (use --intercept-all or --intercept-host HOST)")
    try:
        threading.Thread(target=proxy_server.serve_forever, daemon=True).start()
        dashboard_server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping HTTPS proxy.")
    finally:
        proxy_server.shutdown()
        dashboard_server.shutdown()
        proxy_server.server_close()
        dashboard_server.server_close()


if __name__ == "__main__":
    main()