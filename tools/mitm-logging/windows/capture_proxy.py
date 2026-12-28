#!/usr/bin/env python3
"""Minimal TLS-terminating capture proxy for Windows captures.

Listens on 127.0.0.1:<port>, terminates TLS with --cert/--key (a leaf signed by
the capture CA), forwards HTTP/1.1 requests to api.bambulab.com over TLS, and
appends one wire_addon-compatible NDJSON record per request to --out. The
Windows VM reaches it through an SSH reverse tunnel, so the VM needs no Python.

This is the Linux-side counterpart of wire_addon.py for the Windows capture
path; the emitted records have the same keys import_flow.py reads.
"""
import argparse
import base64
import hashlib
import http.client
import json
import os
import socket
import ssl
import threading
import time
import urllib.parse


def redact_headers(headers):
    out = []
    for k, v in headers:
        if k.lower() == "authorization" and v.lower().startswith("bearer "):
            out.append([k, "Bearer <tok>"])
        else:
            out.append([k, v])
    return out


class Handler:
    def __init__(self, args):
        self.args = args
        self.out = open(args.out, "a", buffering=1, encoding="utf-8")
        self.lock = threading.Lock()
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(args.cert, args.key)
        self.client_ctx = ssl.create_default_context()

    def log(self, rec):
        rec.setdefault("ts_ms", int(time.time() * 1000))
        with self.lock:
            self.out.write(json.dumps(rec, ensure_ascii=False) + "\n")

    def serve_forever(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", self.args.port))
        srv.listen(32)
        while True:
            conn, _ = srv.accept()
            threading.Thread(target=self.handle_conn, args=(conn,), daemon=True).start()

    def handle_conn(self, raw):
        try:
            tls = self.ctx.wrap_socket(raw, server_side=True)
        except Exception as e:
            self.log({"error": "tls_accept: %r" % (e,)})
            try:
                raw.close()
            except Exception:
                pass
            return
        buf = b""
        try:
            while True:
                while b"\r\n\r\n" not in buf:
                    chunk = tls.recv(65536)
                    if not chunk:
                        return
                    buf += chunk
                head, rest = buf.split(b"\r\n\r\n", 1)
                lines = head.decode("latin-1").split("\r\n")
                parts = lines[0].split(" ")
                if len(parts) < 2:
                    return
                method, target = parts[0], parts[1]
                headers = []
                for line in lines[1:]:
                    if ":" in line:
                        k, v = line.split(":", 1)
                        headers.append((k.strip(), v.strip()))
                hdr = {k.lower(): v for k, v in headers}
                if hdr.get("expect", "").lower() == "100-continue":
                    tls.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
                if "chunked" in hdr.get("transfer-encoding", "").lower():
                    body, buf = self.read_chunked(tls, rest)
                else:
                    clen = int(hdr.get("content-length", "0") or "0")
                    body = rest
                    while len(body) < clen:
                        chunk = tls.recv(min(65536, clen - len(body)))
                        if not chunk:
                            return
                        body += chunk
                    body, buf = body[:clen], body[clen:]
                self.forward(tls, method, target, headers, body)
                if hdr.get("connection", "").lower() == "close":
                    return
        except Exception:
            pass
        finally:
            try:
                tls.close()
            except Exception:
                pass

    @staticmethod
    def read_chunked(tls, buf):
        body = b""
        while True:
            while b"\r\n" not in buf:
                chunk = tls.recv(65536)
                if not chunk:
                    raise EOFError("chunk header")
                buf += chunk
            size_line, buf = buf.split(b"\r\n", 1)
            size = int(size_line.split(b";", 1)[0], 16)
            if size == 0:
                while b"\r\n\r\n" not in buf and not buf.startswith(b"\r\n"):
                    chunk = tls.recv(65536)
                    if not chunk:
                        break
                    buf += chunk
                if buf.startswith(b"\r\n"):
                    return body, buf[2:]
                _, buf = buf.split(b"\r\n\r\n", 1)
                return body, buf
            while len(buf) < size + 2:
                chunk = tls.recv(65536)
                if not chunk:
                    raise EOFError("chunk body")
                buf += chunk
            body += buf[:size]
            buf = buf[size + 2:]

    def forward(self, tls, method, target, headers, body):
        raw_target = target
        if target.startswith("http://") or target.startswith("https://"):
            parsed = urllib.parse.urlsplit(target)
            target = parsed.path or "/"
            if parsed.query:
                target += "?" + parsed.query
        path, _, query = target.partition("?")
        rec = {
            "t_req_ms": int(time.time() * 1000),
            "method": method,
            "path": path,
            "query": target,
            "headers": redact_headers(headers),
            "blen": len(body),
            "body": body.decode("utf-8", "replace"),
            "status": 0,
        }
        try:
            conn = http.client.HTTPSConnection(
                self.args.upstream, 443, timeout=20, context=self.client_ctx
            )
            conn.putrequest(method, target, skip_host=True, skip_accept_encoding=True)
            conn.putheader("Host", self.args.upstream)
            for k, v in headers:
                if k.lower() in (
                    "connection",
                    "content-length",
                    "transfer-encoding",
                    "expect",
                    "host",
                ):
                    continue
                conn.putheader(k, v)
            if body or method in ("POST", "PUT", "PATCH"):
                conn.putheader("Content-Length", str(len(body)))
            conn.putheader("Connection", "close")
            conn.endheaders(body if body else None)
            resp = conn.getresponse()
            data = resp.read()
            resp_headers = resp.getheaders()
            rec["status"] = resp.status
            rec["resp_len"] = len(data)
            conn.close()
        except Exception as e:
            rec["upstream_error"] = repr(e)
            rec["status"] = 502
            data = b'{"error":"upstream"}'
            resp_headers = [("Content-Type", "application/json")]
        self.log(rec)
        out = [f"HTTP/1.1 {rec['status']} X\r\n".encode()]
        for k, v in resp_headers:
            if k.lower() in ("transfer-encoding", "content-length", "connection"):
                continue
            out.append(f"{k}: {v}\r\n".encode("latin-1"))
        out.append(f"Content-Length: {len(data)}\r\n".encode())
        out.append(b"Connection: close\r\n\r\n")
        tls.sendall(b"".join(out) + data)
        raise ConnectionError("close after response")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--cert", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--upstream", default="api.bambulab.com")
    args = ap.parse_args()
    if os.path.exists(args.out):
        os.unlink(args.out)
    Handler(args).serve_forever()


if __name__ == "__main__":
    main()
