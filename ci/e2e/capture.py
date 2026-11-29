"""mitmproxy addon: dump every request/response (headers + small text bodies) as JSONL.

Env:
  CAPTURE_OUT   output file (append)           default /tmp/dp-ci-capture.jsonl
  CAPTURE_SIDE  "upstream" | "client"          default "?"
"""
import json
import base64
import os
import time

from mitmproxy import ctx, http

OUT = os.environ.get("CAPTURE_OUT", "/tmp/dp-ci-capture.jsonl")
SIDE = os.environ.get("CAPTURE_SIDE", "?")
MAX_BODY = int(os.environ.get("CAPTURE_MAX_BODY", "262144"))


def _write(rec):
    rec["ts"] = round(time.time(), 3)
    rec["side"] = SIDE
    with open(OUT, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=True) + "\n")


def _headers(h):
    # keep duplicate headers as lists; lowercase names
    out = {}
    for k, v in h.items(multi=True):
        out.setdefault(k.lower(), []).append(v)
    return out


def request(flow: http.HTTPFlow):
    body = flow.request.raw_content or b""
    rec = {
        "dir": "req",
        "id": flow.id,
        "method": flow.request.method,
        "scheme": flow.request.scheme,
        "host": flow.request.host,
        "host_header": flow.request.host_header,
        "sni": flow.client_conn.sni if flow.client_conn else None,
        "server_address": list(flow.server_conn.address) if flow.server_conn and flow.server_conn.address else None,
        "port": flow.request.port,
        "path": flow.request.path,
        "http_version": flow.request.http_version,
        "headers": _headers(flow.request.headers),
        "body_len": len(body),
    }
    if body and len(body) <= MAX_BODY and flow.request.method != "GET":
        rec["body"] = body.decode("utf-8", "replace")
    _write(rec)


def response(flow: http.HTTPFlow):
    body = flow.response.raw_content or b""
    ct = (flow.response.headers.get("content-type") or "").lower()
    enc = (flow.response.headers.get("content-encoding") or "").lower()
    rec = {
        "dir": "res",
        "id": flow.id,
        "method": flow.request.method,
        "host": flow.request.host,
        "host_header": flow.request.host_header,
        "path": flow.request.path,
        "status": flow.response.status_code,
        "reason": flow.response.reason,
        "http_version": flow.response.http_version,
        "headers": _headers(flow.response.headers),
        "body_len": len(body),
    }
    small = len(body) <= MAX_BODY
    if body and small and ("json" in ct or "text" in ct or flow.response.status_code >= 400):
        if enc and enc != "identity":
            # runtime/edge may gzip/br-compress responses to clients that accept it: keep raw bytes so the
            # analyser can decompress and scan them (a plain-text scan would silently miss compressed leaks)
            rec["body_b64"] = base64.b64encode(body).decode("ascii")
            rec["body_enc"] = enc
        else:
            rec["body"] = body.decode("utf-8", "replace")
    _write(rec)


def error(flow: http.HTTPFlow):
    _write({"dir": "err", "id": flow.id, "method": flow.request.method,
            "host": flow.request.host, "path": flow.request.path,
            "error": str(flow.error.msg) if flow.error else "unknown"})


def done():
    _write({"dir": "done"})
