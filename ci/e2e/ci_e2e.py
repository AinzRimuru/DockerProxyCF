#!/usr/bin/env python3
"""
E2E CI matrix for DockerProxyCF — real `wrangler dev` (workerd) + real `docker pull` + mitmproxy MITM.

Topology
--------
  docker / curl ──http──> mitmdump :8787 (reverse, side=client) ──> workerd :8788
  workerd (gid wrkmitm) ──:443──> iptables REDIRECT ──> mitmdump :18081 (transparent, side=upstream) ──TLS──> Docker Hub
  workerd trusts the mitm CA through NODE_EXTRA_CA_CERTS (miniflare forwards it as workerd trustedCertificates).

Per auth mode:
  1. write .dev.vars (+ seed local D1), start `wrangler dev`
  2. curl probes + `docker pull` (explicit registry, shorthand name, registry-mirror) against 127.0.0.1:8787
  3. stop, analyse the capture: client-visible responses must not leak anything, upstream requests must carry
     only the credentials the mode is supposed to use.

Env
---
  CI_DH_USER / CI_DH_PASS   real Docker Hub test account (optional). Without it, account modes use bogus
                            credentials: the pull is expected to fail but header handling is still asserted.
  DP_MODES                  comma list to restrict modes (default: all)
  DP_REPO                   repo root (default: two levels above this file, i.e. ci/e2e → repo)
  DP_SKIP_DOCKER=1          skip docker pulls (curl probes only)
  DP_VERBOSE=1              print details of passing checks too
  DP_KNOWN_FAILURES         comma list of substrings; matching failing checks are reported as "known" and
                            do not fail the run (use to adopt the CI while fixes are pending)
  DP_TRACE_AFTER=N          dump a Python traceback every N seconds (debugging hangs)
  MITMDUMP / MITM_CA_DIR    override mitmdump path / CA directory (defaults ~/.mitm/bin/mitmdump, ~/.mitm/ca)
  GITHUB_STEP_SUMMARY       if set, a markdown summary is appended to it

Exit codes: 0 all checks passed · 1 assertion failures · 2 Docker Hub anonymous rate limit hit (retry later)
            · 3 setup error (mitmdump/wrangler/CA missing, wrangler dev did not start)
"""
import base64
import gzip
import zlib
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.environ.get("DP_REPO") or os.path.abspath(os.path.join(HERE, "..", ".."))
WRANGLER = os.path.join(REPO, "node_modules", ".bin", "wrangler")
MITMDUMP = os.environ.get("MITMDUMP") or os.path.expanduser("~/.mitm/bin/mitmdump")
CA_DIR = os.environ.get("MITM_CA_DIR") or os.path.expanduser("~/.mitm/ca")
CA = os.path.join(CA_DIR, "mitmproxy-ca-cert.pem")
GID_GROUP = "wrkmitm"
WORKER_PORT = 8788
CLIENT_PORT = 8787
CLIENT = f"http://127.0.0.1:{CLIENT_PORT}"
UPSTREAM_PORT = 18081
CAPTURE = "/tmp/dp-ci-capture.jsonl"
LOGS = os.path.join(HERE, "logs")
STATE = os.path.join(HERE, ".wrangler-state")
DEVVARS = os.path.join(HERE, ".dev.vars")
CONFIG = os.path.join(HERE, "wrangler.test.jsonc")
UPSTREAM_HOSTS = ["registry-1.docker.io", "auth.docker.io",
                   "production.cloudflare.docker.com", "production.cloudfront.docker.com"]

TEST_KEY = "ci-proxy-token-key-0123456789abcdef"
ACCESS_KEY = "ci-access-key-DoNotLeak"
REAL_USER = os.environ.get("CI_DH_USER")
REAL_PASS = os.environ.get("CI_DH_PASS")
ACCT = {"username": REAL_USER or "ci-bogus-user", "password": REAL_PASS or "ci-bogus-pass-DoNotLeak"}
ACCT2 = {"username": REAL_USER or "ci-bogus-user2", "password": REAL_PASS or "ci-bogus-pass2-DoNotLeak"}
HAVE_REAL_CREDS = bool(REAL_USER and REAL_PASS)

MODES = {
    "passthrough":           {"vars": {}},
    "single-account":        {"vars": {"DH_USERNAME": ACCT["username"], "DH_PASSWORD": ACCT["password"]}, "accounts": [ACCT]},
    "pool":                  {"vars": {"__D1__": "1"}, "accounts": [ACCT, ACCT2]},
    "protected-anon":        {"vars": {"PROXY_TOKEN_KEY": TEST_KEY}},
    "protected-access":      {"vars": {"PROXY_TOKEN_KEY": TEST_KEY, "ACCESS_KEY": ACCESS_KEY}},
    "protected-single":      {"vars": {"PROXY_TOKEN_KEY": TEST_KEY, "DH_USERNAME": ACCT["username"], "DH_PASSWORD": ACCT["password"]}, "accounts": [ACCT]},
    "protected-pool-access": {"vars": {"PROXY_TOKEN_KEY": TEST_KEY, "ACCESS_KEY": ACCESS_KEY, "__D1__": "1"}, "accounts": [ACCT, ACCT2]},
}
STRIP_RES = ["docker-ratelimit-source", "ratelimit-limit", "ratelimit-remaining", "ratelimit-reset",
             "x-ratelimit-limit", "x-ratelimit-remaining", "x-ratelimit-reset"]
DROP_REQ = ["host", "cf-connecting-ip", "cf-ipcountry", "cf-ray", "cf-worker", "x-forwarded-for",
            "x-forwarded-proto", "x-real-ip", "cdn-loop", "via"]

mitm_procs = []
worker_procs = []
installed_ips = []


# ---------------------------------------------------------------- helpers
def log(msg=""):
    print(msg, flush=True)


def sh(cmd, **kw):
    kw.setdefault("capture_output", True)
    kw.setdefault("text", True)
    return subprocess.run(cmd, **kw)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


OPENER = urllib.request.build_opener(NoRedirect)


LEAK_MARK = "CI-LEAK-"
# Synthetic client headers: everything here must be dropped before the request reaches Docker Hub.
FAKE_HDRS = {
    "X-Forwarded-For": f"{LEAK_MARK}xff-203.0.113.1", "CF-Connecting-IP": f"{LEAK_MARK}cfip-203.0.113.2",
    "CF-IPCountry": f"{LEAK_MARK}country", "CF-Ray": f"{LEAK_MARK}ray", "CF-Visitor": f'{{"scheme":"{LEAK_MARK}visitor"}}',
    "CF-Worker": f"{LEAK_MARK}cfworker", "X-Real-IP": f"{LEAK_MARK}xreal", "Via": f"1.1 {LEAK_MARK}via",
    "CDN-Loop": f"{LEAK_MARK}cdnloop", "X-Forwarded-Proto": f"{LEAK_MARK}proto", "Cookie": f"ci_session={LEAK_MARK}cookie",
    "X-Access-Key": f"{LEAK_MARK}xaccesskey",
}


def http(method, path, headers=None, url=None, timeout=60):
    """Return (status, headers(lower dict of lists), body_bytes) without following redirects."""
    req = urllib.request.Request(url or (CLIENT + path), method=method)
    for k, v in (FAKE_HDRS if url is None else {}).items():
        req.add_header(k, v)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with OPENER.open(req, timeout=timeout) as r:
            return r.status, {k.lower(): [v] for k, v in r.headers.items()}, r.read()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): [v] for k, v in e.headers.items()}, e.read()
    except Exception as e:  # connection refused / timeout / TLS → status 0
        return 0, {"x-ci-error": [f"{type(e).__name__}: {e}"]}, b""

def http_json(method, path, **kw):
    st, h, b = http(method, path, **kw)
    try:
        return st, h, json.loads(b.decode() or "{}")
    except Exception:
        return st, h, {}


def wait_port(port, timeout=60):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return True
        except OSError:
            time.sleep(0.5)
    return False

def ensure_ca():
    """Generate the self-signed mitm CA on first use (mitmdump creates it in confdir at start-up)."""
    if os.path.exists(CA):
        return
    if not os.path.exists(MITMDUMP):
        raise SystemExit(3)
    os.makedirs(CA_DIR, exist_ok=True)
    p = subprocess.Popen([MITMDUMP, "-q", "--set", f"confdir={CA_DIR}", "-p", "18099"],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(40):
        time.sleep(0.25)
        if os.path.exists(CA):
            break
    p.send_signal(signal.SIGINT)
    try:
        p.wait(10)
    except Exception:
        p.kill()
    if not os.path.exists(CA):
        raise SystemExit(3)

def b64(s):
    return base64.b64encode(s.encode()).decode()


def jwt_header(tok):
    try:
        h = tok.split(".")[0]
        h += "=" * (-len(h) % 4)
        return json.loads(base64.urlsafe_b64decode(h))
    except Exception:
        return {}


# ---------------------------------------------------------------- mitm + iptables
def resolve_upstream_ips():
    ips = set()
    for h in UPSTREAM_HOSTS:
        r = sh(["getent", "ahostsv4", h])
        for line in r.stdout.splitlines():
            ips.add(line.split()[0])
    return sorted(ips)


def iptables_rules(action):
    """One gid-scoped rule for *all* :443 destinations (robust against Docker Hub / CDN DNS rotation):
    only processes running under gid `wrkmitm` (wrangler + workerd) are redirected; mitmdump itself is not."""
    if action == "-D":
        for tool in ("iptables", "ip6tables"):
            r = sh(["sudo", tool, "-t", "nat", "-S", "OUTPUT"])
            for spec in r.stdout.splitlines():
                if f"--to-ports {UPSTREAM_PORT}" in spec:
                    sh(["sudo", tool, "-t", "nat", "-D", "OUTPUT"] + spec.split()[2:])
        return
    for tool in ("iptables", "ip6tables"):
        sh(["sudo", tool, "-t", "nat", "-A", "OUTPUT", "-p", "tcp", "--dport", "443",
            "-m", "owner", "--gid-owner", GID_GROUP, "-j", "REDIRECT", "--to-ports", str(UPSTREAM_PORT)])

def mitm_start():
    os.makedirs(LOGS, exist_ok=True)
    open(CAPTURE, "a").close()
    env = dict(os.environ)
    up = subprocess.Popen(
        [MITMDUMP, "-q", "--mode", "transparent", "--listen-port", str(UPSTREAM_PORT), "--set", f"confdir={CA_DIR}",
         "--set", "stream_large_bodies=1m", "-s", os.path.join(HERE, "capture.py")],
        env={**env, "CAPTURE_OUT": CAPTURE, "CAPTURE_SIDE": "upstream"},
        stdout=open(os.path.join(LOGS, "mitm-upstream.log"), "a"), stderr=subprocess.STDOUT)
    cl = subprocess.Popen(
        [MITMDUMP, "-q", "--mode", f"reverse:http://127.0.0.1:{WORKER_PORT}", "--listen-port", str(CLIENT_PORT), "--set", f"confdir={CA_DIR}",
         "--set", "keep_host_header=true",
         "--set", "stream_large_bodies=1m", "-s", os.path.join(HERE, "capture.py")],
        env={**env, "CAPTURE_OUT": CAPTURE, "CAPTURE_SIDE": "client"},
        stdout=open(os.path.join(LOGS, "mitm-client.log"), "a"), stderr=subprocess.STDOUT)
    mitm_procs.extend([up, cl])
    assert wait_port(UPSTREAM_PORT, 20) and wait_port(CLIENT_PORT, 20), "mitmdump did not start"


def mitm_stop():
    for p in mitm_procs:
        if p.poll() is None:
            p.send_signal(signal.SIGINT)
    for p in mitm_procs:
        try:
            p.wait(10)
        except Exception:
            p.kill()
    mitm_procs.clear()


# ---------------------------------------------------------------- worker
def configure_mode(m):
    """Write .dev.vars and the wrangler config for this mode (D1 binding only for pool modes — a bound-but-empty
    D1 makes the Worker return 503 "no docker hub accounts available" instead of falling back to anonymous)."""
    lines = [f"{k}={v}" for k, v in m["vars"].items() if not k.startswith("__")]
    open(DEVVARS, "w").write("\n".join(lines) + ("\n" if lines else ""))
    d1 = ''',
  "d1_databases": [
    { "binding": "DB", "database_name": "docker-hub-accounts", "database_id": "00000000-0000-0000-0000-000000000000" }
  ]''' if "__D1__" in m["vars"] else ""
    open(CONFIG, "w").write('''{
  // generated per mode by ci_e2e.py — never commit
  "name": "docker-hub-proxy-ci",
  "main": "%s",
  "compatibility_date": "2025-07-01",
  "compatibility_flags": []%s
}
''' % (os.path.relpath(os.path.join(REPO, "src", "index.js"), HERE), d1))
    shutil.rmtree(STATE, ignore_errors=True)
    os.makedirs(STATE, exist_ok=True)
    accounts = m.get("accounts") or []
    if "__D1__" in m["vars"] and accounts:
        base = [WRANGLER, "d1", "execute", "docker-hub-accounts", "--local", "-c", CONFIG, "--persist-to", STATE]
        sh(base + ["--command", "CREATE TABLE IF NOT EXISTS accounts (id INTEGER PRIMARY KEY AUTOINCREMENT, "
                   "username TEXT NOT NULL UNIQUE, password TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, "
                   "rate_limited_until INTEGER DEFAULT 0, last_used INTEGER DEFAULT 0, limited_count INTEGER NOT NULL DEFAULT 0);"])
        for a in accounts:
            esc = lambda s: s.replace("'", "''")
            sh(base + ["--command", f"INSERT INTO accounts(username,password) VALUES('{esc(a['username'])}','{esc(a['password'])}');"])

def worker_start():
    env = dict(os.environ)
    env.update({"NODE_EXTRA_CA_CERTS": CA, "WRANGLER_SEND_METRICS": "false", "WRANGLER_LOG_PATH": os.path.join(LOGS, "wrangler.log")})
    local_node = os.path.expanduser("~/.local/node/bin")  # dev boxes with a tarball Node install; CI uses setup-node's PATH
    if os.path.isdir(local_node):
        env["PATH"] = local_node + ":" + env["PATH"]
    cmd = ["sg", GID_GROUP, "-c", f"{WRANGLER} dev -c {CONFIG} --port {WORKER_PORT} "
                                   f"--persist-to {STATE} --log-level log"]
    t0 = time.time()
    p = subprocess.Popen(["setsid"] + cmd, env=env, cwd=HERE,
                         stdout=open(os.path.join(LOGS, "wrangler-dev.log"), "a"), stderr=subprocess.STDOUT)
    worker_procs.append(p)
    end = time.time() + 90
    while time.time() < end:
        if p.poll() is not None:
            raise RuntimeError("wrangler dev exited early, see logs/wrangler-dev.log")
        try:
            st, _, _ = http("GET", "/", url=f"http://127.0.0.1:{WORKER_PORT}/", timeout=3)
            if st == 200:
                log(f"    worker ready in {round(time.time() - t0, 1)}s") if os.environ.get("DP_VERBOSE") else None
                return
        except Exception:
            pass
        time.sleep(1)
    raise RuntimeError("wrangler dev did not become ready")


def worker_stop():
    # kill the whole process group (setsid → sg → sh → wrangler → workerd)
    r = sh(["pgrep", "-f", "workerd serve"])
    for pid in r.stdout.split():
        sh(["kill", pid])
    for p in worker_procs:
        if p.poll() is None:
            try:
                os.killpg(os.getpgid(p.pid), signal.SIGTERM)
            except Exception:
                p.terminate()
    for p in worker_procs:
        try:
            p.wait(15)
        except Exception:
            p.kill()
            try:
                p.wait(5)
            except Exception:
                pass
    worker_procs.clear()
    time.sleep(1)

# ---------------------------------------------------------------- docker
def docker(*args, check=False):
    r = sh(["docker", *args])
    if check and r.returncode != 0:
        raise RuntimeError(f"docker {' '.join(args)} failed: {r.stderr.strip()[-400:]}")
    return r


# ---------------------------------------------------------------- probes
def token_for(scope, basic=None):
    hdr = {}
    if basic:
        hdr["Authorization"] = "Basic " + b64(basic)
    st, h, j = http_json("GET", f"/token?service=registry.docker.io&scope={urllib.parse.quote(scope)}", headers=hdr)
    return st, j.get("token") or j.get("access_token"), h


def get_with_auth_retry(path, tok, basic_ok, accept=None, extra=None):
    """GET like a real registry client: on 401 re-read the challenge scope, fetch a fresh token, retry once.
    Returns (status, headers, body, tokens_used, retried)."""
    hdr = {"Authorization": "Bearer " + (tok or "")}
    if accept:
        hdr["Accept"] = accept
    hdr.update(extra or {})
    st, h, b = http("GET", path, headers=hdr)
    tokens, retried = [], False
    if st == 401:
        mt = re.search(r'scope="([^"]*)"', hget(h, "www-authenticate") or "")
        if mt and mt.group(1):
            _, tok2, _ = token_for(mt.group(1), basic_ok)
            if tok2:
                tokens.append(tok2)
                retried = True
                hdr["Authorization"] = "Bearer " + tok2
                st, h, b = http("GET", path, headers=hdr)
    return st, h, b, tokens, retried


def run_probes(mode, m, results):
    """curl-style probes through the client-side mitm. Returns dict with collected client-visible tokens."""
    protected = "PROXY_TOKEN_KEY" in m["vars"]
    needs_key = "ACCESS_KEY" in m["vars"]
    account_mode = bool(m.get("accounts"))
    expect_pull_ok = (not account_mode) or HAVE_REAL_CREDS
    collected = {"proxy_jwts": [], "client_tokens": []}

    def check(name, ok, detail=""):
        results.append({"mode": mode, "name": name, "ok": bool(ok), "detail": detail})
        if os.environ.get("DP_VERBOSE"):
            log(f"    {'ok  ' if ok else 'FAIL'} {name}" + (f"   — {detail}" if detail and not ok else ""))

    # info page / method / CORS / SSRF / 404
    st, h, b = http("GET", "/")
    check("GET / → 200 html", st == 200 and b"docker pull" in b, f"status={st}")
    st, h, b = http("POST", "/v2/")
    check("POST /v2/ → 405", st == 405, f"status={st}")
    st, h, b = http("OPTIONS", "/v2/")
    check("OPTIONS → 204 + CORS", st == 204 and "access-control-allow-origin" in h, f"status={st}")
    st, h, b = http("GET", "/redirect_to_evil.example.com/x")
    check("redirect_to_<non-docker> → 403 (SSRF guard)", st == 403, f"status={st}")
    st, h, b = http("GET", "/nothing")
    check("unknown path → 404", st == 404, f"status={st}")

    # unauthenticated ping → 401 challenge pointing back at us
    st, h, b = http("GET", "/v2/")
    www = (h.get("www-authenticate") or [""])[0]
    bogus = account_mode and not HAVE_REAL_CREDS
    check("GET /v2/ (no auth) → 401 challenge with realm=<self>/token (or 200 when the Worker authenticates upstream itself)",
          (st == 401 and f'realm="{CLIENT}/token"' in www) or (st == 200 and account_mode) or (bogus and st in (429, 503, 502)),
          f"status={st} www={www[:80]}")
    if bogus and st in (429, 503, 502):
        err_code = ""
        try:
            err_code = json.loads(b)["errors"][0]["code"]
        except Exception:
            pass
        check("bad upstream credentials → 503 UPSTREAM_AUTH_FAILED without Retry-After (not 'rate limited 6h')",
              st == 503 and err_code == "UPSTREAM_AUTH_FAILED" and "retry-after" not in h, f"status={st} code={err_code} retry-after={h.get('retry-after')}")
    check("/v2/ response has docker-distribution-api-version", "docker-distribution-api-version" in h, "")
    leaked = [k for k in STRIP_RES if k in h]
    check("/v2/ response strips ratelimit headers", not leaked, f"leaked={leaked}")

    # token endpoint
    basic_ok = f"x:{ACCESS_KEY}" if needs_key else None
    basic_bad = "x:wrong-password" if needs_key else None
    if needs_key:
        st, tok, _ = token_for("", basic_bad)
        check("/token with wrong ACCESS_KEY → 401", st == 401, f"status={st}")
        st, h, b = http("GET", "/v2/", headers={"Authorization": "Basic " + b64(basic_bad)})
        check("/v2/ with wrong Basic creds (protected) → 401", st == 401, f"status={st}")
    st, tok, _ = token_for("repository:library/alpine:pull", basic_ok)
    check("/token issues a token" if not (account_mode and not protected and not HAVE_REAL_CREDS) else "/token (passthrough w/ bad creds) → 401 from auth.docker.io",
          (st == 200 and bool(tok)) or (st == 401 and account_mode and not protected and not HAVE_REAL_CREDS), f"status={st}")
    if tok:
        if protected:
            alg = jwt_header(tok).get("alg")
            check("/token (protected) issues HS256 proxy JWT", alg == "HS256", f"alg={alg}")
            collected["proxy_jwts"].append(tok)
        else:
            collected["client_tokens"].append(tok)
            alg = jwt_header(tok).get("alg")
            check("/token (passthrough) returns upstream token (RS256, by design)", alg == "RS256", f"alg={alg}")

    # manifest HEAD + GET with the token
    auth = {"Authorization": "Bearer " + (tok or "")}
    if needs_key and tok:
        # alternative ACCESS_KEY carriers accepted by extractAccessKey: ?key= query and X-Access-Key header (FAKE value is replaced here)
        st_k, h_k, b_k = http("GET", f"/v2/library/alpine/manifests/latest?key={ACCESS_KEY}", headers=auth)
        check("ACCESS_KEY via ?key= accepted by the proxy (status same as Bearer-only request)", st_k in (200, 307) or not expect_pull_ok, f"status={st_k}")
        st_k, h_k, b_k = http("GET", "/v2/library/alpine/manifests/latest", headers={**auth, "X-Access-Key": ACCESS_KEY})
        check("ACCESS_KEY via X-Access-Key header accepted by the proxy", st_k in (200, 307) or not expect_pull_ok, f"status={st_k}")
    st, h, b = http("HEAD", "/v2/library/alpine/manifests/latest", headers={**auth, "Accept": "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json"})
    ok = st == 200 if expect_pull_ok else st in (429, 401, 503)
    check("HEAD manifest → expected status", ok, f"status={st} expected={'200' if expect_pull_ok else '4xx'}")
    leaked = [k for k in STRIP_RES if k in h]
    check("manifest response strips ratelimit headers", not leaked, f"leaked={leaked}")
    st, h, b = http("GET", "/v2/library/alpine/manifests/latest", headers={**auth, "Accept": "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json"})
    check("GET manifest → expected status", (st == 200) == expect_pull_ok, f"status={st}")
    index = {}
    if st == 200:
        try:
            index = json.loads(b)
        except Exception:
            index = {}

    # shorthand name (rewriteOfficialImage): behave like a real client (one re-auth on 401)
    st, tok2, _ = token_for("repository:alpine:pull", basic_ok)
    if tok2:
        (collected["proxy_jwts"] if protected else collected["client_tokens"]).append(tok2)
    st, h, b, extra_toks, retried = get_with_auth_retry("/v2/alpine/tags/list", tok2, basic_ok)
    for t in extra_toks:
        (collected["proxy_jwts"] if protected else collected["client_tokens"]).append(t)
    check("GET /v2/alpine/tags/list (shorthand → library/alpine) → expected status",
          (st == 200) == expect_pull_ok, f"status={st} retried_after_401={retried}")
    if st == 200:
        check("tags/list body has 'tags'", b'"tags"' in b, "")

    # OCI Distribution 1.1 referrers endpoint — docker queries it during pull (attestations / signatures)
    ref_digest = (index.get("manifests") or [{}])[0].get("digest") if isinstance(index.get("manifests"), list) and index["manifests"] else None
    if ref_digest and tok and expect_pull_ok:
        st, h, b, _, _ = get_with_auth_retry(f"/v2/library/alpine/referrers/{ref_digest}", tok, basic_ok, accept="application/vnd.oci.image.index.v1+json")
        check("GET /v2/<repo>/referrers/<digest> (OCI 1.1) → 200/404 via the proxy", st in (200, 404),
              f"status={st} ({'Worker-minted token' if protected or account_mode else 'passthrough'})")
    # blob via rewritten 307 → /redirect_to_<cdn>/… and digest check
    digest = None
    manifests = index.get("manifests") if "manifests" in index else None
    if manifests:
        # pick the linux/amd64 manifest, fetch it, take first layer digest
        for mfr in manifests:
            plat = mfr.get("platform", {})
            if plat.get("architecture") == "amd64" and plat.get("os") == "linux":
                st, h, b = http("GET", f"/v2/library/alpine/manifests/{mfr['digest']}", headers={**auth, "Accept": "application/vnd.oci.image.manifest.v1+json"})
                if st == 200:
                    try:
                        digest = json.loads(b)["layers"][0]["digest"]
                    except Exception:
                        pass
                break
    elif "layers" in index:
        digest = index["layers"][0]["digest"]
    if digest and expect_pull_ok:
        st, h, b = http("GET", f"/v2/library/alpine/blobs/{digest}", headers=auth)
        loc = (h.get("location") or [""])[0]
        check("GET blob → 307 with Location rewritten to <self>/redirect_to_<cdn>",
              st == 307 and loc.startswith(f"{CLIENT}/redirect_to_") and "cloudflare.docker.com" in loc or "docker.com" in loc,
              f"status={st} loc={loc[:90]}")
        if loc.startswith(CLIENT):
            st, h, b = http("GET", "", url=loc, headers=auth)
            sha = "sha256:" + hashlib.sha256(b).hexdigest()
            check("redirect_to_<cdn> → 200 and body sha256 == digest", st == 200 and sha == digest, f"status={st} len={len(b)}")
            leaked = [k for k in STRIP_RES if k in h]
            check("CDN response strips ratelimit headers", not leaked, f"leaked={leaked}")
            check("CDN response keeps CORS header", "access-control-allow-origin" in h, "")

    # docker login (ACCESS_KEY modes only) + real pulls
    if os.environ.get("DP_SKIP_DOCKER") != "1":
        docker("logout", CLIENT.replace("http://", ""))
        if needs_key:
            r = subprocess.run(["docker", "login", CLIENT.replace("http://", ""), "-u", "ci", "--password-stdin"],
                               input="wrong-password\n", capture_output=True, text=True)
            check("docker login with wrong ACCESS_KEY → fails", r.returncode != 0, r.stderr.strip()[-120:])
            r = subprocess.run(["docker", "login", CLIENT.replace("http://", ""), "-u", "ci", "--password-stdin"],
                               input=ACCESS_KEY + "\n", capture_output=True, text=True)
            check("docker login with correct ACCESS_KEY → succeeds" if expect_pull_ok else "docker login with correct ACCESS_KEY → 429 (bogus upstream creds)",
                  (r.returncode == 0) == expect_pull_ok, r.stderr.strip()[-120:])

        pulls = [
            ("docker pull explicit 127.0.0.1:8787/library/alpine:latest", ["pull", f"127.0.0.1:{CLIENT_PORT}/library/alpine:latest"], f"127.0.0.1:{CLIENT_PORT}/library/alpine:latest"),
            ("docker pull shorthand 127.0.0.1:8787/busybox:1.36 (rewriteOfficialImage)", ["pull", f"127.0.0.1:{CLIENT_PORT}/busybox:1.36"], f"127.0.0.1:{CLIENT_PORT}/busybox:1.36"),
            ("docker pull hello-world via registry-mirror", ["pull", "hello-world:latest"], "hello-world:latest"),
        ]
        for name, argv, ref in pulls:
            docker("rmi", "-f", ref)
            r = docker(*argv)
            mirror = "mirror" in name
            if mirror and not expect_pull_ok:
                # docker silently falls back to Docker Hub when the mirror fails; the capture proves the mirror was tried
                check(name + " → attempted (bogus creds; fallback to Docker Hub expected)", True,
                      (r.stderr.strip().splitlines() or r.stdout.strip().splitlines() or [""])[-1][:160])
            else:
                check(name + (" → succeeds" if expect_pull_ok else " → fails cleanly (bogus creds)"),
                      (r.returncode == 0) == expect_pull_ok, (r.stderr.strip().splitlines() or r.stdout.strip().splitlines() or [""])[-1][:160])
            docker("rmi", "-f", ref)
        docker("logout", CLIENT.replace("http://", ""))
    return collected


# ---------------------------------------------------------------- analysis
def load_records(offset):
    recs = []
    with open(CAPTURE, "rb") as f:
        f.seek(offset)
        for line in f.read().decode("utf-8", "replace").splitlines():
            try:
                recs.append(json.loads(line))
            except Exception:
                pass
    flows = {}
    for r in recs:
        if r.get("dir") in ("req", "res", "err"):
            flows.setdefault(r["id"], {})[r["dir"]] = r
    return list(flows.values())


def hget(headers, name):
    v = headers.get(name)
    return v[0] if v else None


def hjoin(headers):
    return " ".join(f"{k}: {', '.join(v)}" for k, v in headers.items())


def res_body(res):
    """Decoded text of a captured response body (handles body_b64 + content-encoding gzip/deflate/br)."""
    enc = res.get("body_enc")
    if not res.get("body_b64"):
        return res.get("body") or ""
    raw = base64.b64decode(res["body_b64"])
    try:
        if enc == "gzip":
            raw = gzip.decompress(raw)
        elif enc == "deflate":
            raw = zlib.decompress(raw)
        elif enc == "br":
            import brotli  # optional: pip install brotli
            raw = brotli.decompress(raw)
        return raw.decode("utf-8", "replace")
    except Exception:
        return ""

def analyse(mode, m, collected, offset, results):
    protected = "PROXY_TOKEN_KEY" in m["vars"]
    account_mode = bool(m.get("accounts"))
    flows = load_records(offset)
    upstream = [f for f in flows if f.get("req", {}).get("side") == "upstream"]
    client = [f for f in flows if f.get("req", {}).get("side") == "client"]
    secrets = {"PROXY_TOKEN_KEY": TEST_KEY, "ACCESS_KEY": ACCESS_KEY}
    for a in m.get("accounts") or []:
        secrets[f"password of {a['username']}"] = a["password"]
        secrets[f"username {a['username']}"] = a["username"]
    upstream_tokens = []
    for f in upstream:
        res = f.get("res")
        if res and (res.get("host_header") == "auth.docker.io") and res.get("path", "").startswith("/token") and res.get("body"):
            try:
                tok = json.loads(res["body"]).get("token")
                if tok:
                    upstream_tokens.append(tok)
            except Exception:
                pass
    proxy_jwts = collected["proxy_jwts"]
    client_tokens = collected["client_tokens"]

    def check(name, ok, detail=""):
        results.append({"mode": mode, "name": name, "ok": bool(ok), "detail": detail})
        if os.environ.get("DP_VERBOSE"):
            log(f"    {'ok  ' if ok else 'FAIL'} {name}" + (f"   — {detail}" if detail and not ok else ""))

    # --- upstream request hygiene
    reg = [f for f in upstream if f.get("req", {}).get("host_header") == "registry-1.docker.io"]
    auth_reqs = [f for f in upstream if f.get("req", {}).get("host_header") == "auth.docker.io"]
    cdn = [f for f in upstream if f.get("req", {}).get("host_header") not in ("registry-1.docker.io", "auth.docker.io")]
    expect_pull_ok = (not account_mode) or HAVE_REAL_CREDS
    scoped = re.compile(r"^/v2/.+/(manifests|blobs|tags)/")
    check("upstream: saw registry-1.docker.io traffic (MITM in path)", len(reg) > 0 or not expect_pull_ok, f"flows={len(reg)}")
    check("upstream: saw auth.docker.io traffic", len(auth_reqs) > 0, f"flows={len(auth_reqs)}")
    mints = [f for f in auth_reqs if not hget(f["req"]["headers"], "user-agent")]        # Worker-initiated (no UA)
    passed = [f for f in auth_reqs if hget(f["req"]["headers"], "user-agent")]           # client /token passthrough
    if account_mode:
        expected_basic = {"Basic " + b64(f"{a['username']}:{a['password']}") for a in m["accounts"]}
        bad = [hget(f["req"]["headers"], "authorization") for f in mints if hget(f["req"]["headers"], "authorization") not in expected_basic]
        check("upstream auth.docker.io: Worker-initiated mints always use Basic <configured account>", not bad, f"bad={[b[:30] + '…' if b else b for b in bad][:3]} of {len(mints)}")
        if not HAVE_REAL_CREDS:
            # one pull touches ≤ 4 scopes (ping + 3 images); with a 30s negative cache each account|scope is minted at most ~2×
            check("mint failures are negatively cached (no hammering of auth.docker.io with bad credentials)", len(mints) <= 8 * len(m["accounts"]),
                  f"{len(mints)} mints for {len(m['accounts'])} account(s) during the whole run")
    else:
        withauth = [f for f in mints if hget(f["req"]["headers"], "authorization")]
        check("upstream auth.docker.io: anonymous token requests carry no Authorization", not withauth, f"{len(withauth)} with auth")
    if passed:
        log(f"    info: {len(passed)} client /token requests were passed through to auth.docker.io ({'with' if any(hget(f['req']['headers'], 'authorization') for f in passed) else 'without'} credentials) — non-protected mode hands real upstream tokens to clients by design")
    reg_auth = [(hget(f["req"]["headers"], "authorization") or "") for f in reg]
    proxy_upstream = [a for a in reg_auth if any(j in a for j in proxy_jwts) or jwt_header(a[7:]) .get("alg") == "HS256"]
    check("upstream registry-1.docker.io: never receives proxy JWT", not proxy_upstream, f"{len(proxy_upstream)} hits")
    reg_basic = [a for a in reg_auth if a.startswith("Basic")]
    check("upstream registry-1.docker.io: never receives Basic credentials", not reg_basic, f"{len(reg_basic)} hits")
    if account_mode:
        noauth = [f for f in reg if scoped.match(f["req"]["path"]) and not hget(f["req"]["headers"], "authorization")]
        check("upstream registry-1.docker.io: every manifests/blobs/tags request carries a Worker-minted Bearer (account mode)", not noauth, f"{len(noauth)} without Authorization")
        bypass = [f["req"]["path"][:60] for f in reg if not scoped.match(f["req"]["path"])]
        check("upstream registry-1.docker.io: no request bypasses the account pool (paths outside manifests/blobs/tags, e.g. /referrers/)", not bypass, f"bypassed={bypass[:3]}")
    leaked_vals = set()
    cfw_values = set()
    for f in upstream:
        for k, vs in f["req"]["headers"].items():
            for v in vs:
                if LEAK_MARK in v:
                    leaked_vals.add(k)
                if k == "cf-worker":
                    cfw_values.add(v)
    check("upstream: client cf-*/x-forwarded-*/via/cookie/x-access-key values never forwarded", not leaked_vals,
          f"leaked headers={sorted(leaked_vals)}")
    check("upstream: ACCESS_KEY value never forwarded (header or ?key= in URL)",
          not any(ACCESS_KEY in hjoin(f["req"]["headers"]) or ACCESS_KEY in f["req"]["path"] for f in upstream),
          f"in header={[hjoin(f['req']['headers']).count(ACCESS_KEY) for f in upstream if ACCESS_KEY in hjoin(f['req']['headers'])][:3]} in path={[f['req']['path'][:60] for f in upstream if ACCESS_KEY in f['req']['path']][:3]}")
    if cfw_values:
        log(f"    info: runtime-injected header on every upstream request: cf-worker={sorted(cfw_values)} (workerd adds it after the Worker's fetch(); not controllable from Worker code)")
    cdn_auth = [a for a in (hget(f["req"]["headers"], "authorization") or "" for f in cdn) if a]  # non-empty values only
    cdn_jwt = [a for a in cdn_auth if any(j in a for j in proxy_jwts) or (a.startswith("Bearer ") and jwt_header(a[7:]).get("alg") == "HS256")]
    cdn_cookie = [f for f in cdn if "cookie" in f["req"]["headers"]]
    check("upstream CDN: no Authorization/Cookie forwarded via /redirect_to_*",
          not cdn_auth and not cdn_cookie,
          f"cdn flows={len(cdn)} with Authorization={len(cdn_auth)} (proxy JWTs={len(cdn_jwt)}) with Cookie={len(cdn_cookie)}")
    if account_mode and not HAVE_REAL_CREDS:
        mirror_err = [f for f in client if f.get("res") and f["res"].get("path", "").startswith("/v2/") and f["res"].get("status") in (429, 503, 401)]
        check("account mode w/ bogus creds: proxy answered docker's mirror attempt with 4xx/5xx (docker fell back)", bool(mirror_err),
              f"statuses={[f['res']['status'] for f in mirror_err][:6]}")

    # --- client-visible leak scan
    allow_upstream_token = not protected  # non-protected /token passes the real (anon or account) token through by design
    leaked = []
    for f in client:
        res = f.get("res")
        if not res:
            continue
        blob = hjoin(res["headers"]) + "\n" + res_body(res)
        for k, v in secrets.items():
            if v and v in blob:
                leaked.append(f"{k} in response {res['method']} {res['path'][:50]} [{res['status']}]")
        if not allow_upstream_token:
            for tok in upstream_tokens:
                if tok and tok in blob:
                    leaked.append(f"upstream token in response {res['method']} {res['path'][:50]} [{res['status']}]")
    check("client-visible responses: no secrets (keys, creds, usernames, upstream tokens)", not leaked, "; ".join(leaked[:3]))
    stripped = set()
    realms = set()
    for f in client:
        res = f.get("res")
        if not res:
            continue
        stripped |= {k for k in STRIP_RES if k in res["headers"]}
        www = hget(res["headers"], "www-authenticate")
        if www and res.get("path", "").startswith("/v2"):
            mt = re.search(r'realm="([^"]*)"', www)
            realms.add(mt.group(1) if mt else www)
    check("client-visible responses: ratelimit/ratelimit-source headers stripped", not stripped, f"seen={sorted(stripped)}")
    # error responses: registry-style JSON with an error code only — never raw exception text / upstream hosts / status details
    bad_err = []
    for f in client:
        res = f.get("res")
        if res and res.get("status", 0) >= 500 and res.get("path", "").startswith(("/v2", "/token", "/redirect_to_")):
            if res.get("method") == "HEAD":
                continue  # HEAD carries headers only; the status/code is asserted on the GET counterparts
            body = res_body(res)
            try:
                code = json.loads(body)["errors"][0]["code"]
            except Exception:
                code = None
            if not code or re.search(r"proxy error|upstream error|auth\.docker\.io|registry-1\.docker\.io|TypeError|Error:|token endpoint", body):
                bad_err.append(f"{res['method']} {res['path'][:40]} [{res['status']}] enc={res.get('body_enc', '-')} {body[:80]!r}")
    check("client-visible 5xx: structured errors[].code only (no raw messages / upstream hosts)", not bad_err, "; ".join(bad_err[:2]))
    check("client-visible 401 challenges: realm always the proxy itself", all(r == f"{CLIENT}/token" for r in realms), f"realms={sorted(realms)}")
    if protected:
        check("protected mode: client never receives an HS256 proxy token upstream-side (sanity)", all(jwt_header(t).get("alg") != "HS256" for t in upstream_tokens), "")

    # Docker Hub's anonymous limit (shared runner IPs): "You have reached your unauthenticated pull rate limit"
    hub_limited = any((f.get("res") or {}).get("status") == 429 and "rate limit" in res_body(f.get("res") or {}) for f in reg)
    if hub_limited:
        log("    info: Docker Hub returned 429 'pull rate limit' to the proxy itself (anonymous quota of this IP) — pull failures after this point are infrastructure, not the proxy")
    return {"upstream_flows": len(upstream), "client_flows": len(client), "cdn_flows": len(cdn), "hub_rate_limited": hub_limited}


# ---------------------------------------------------------------- main
CATEGORY_RULES = [  # first match wins; leak checks are matched first on purpose
    ("leak", r"no secrets|strips ratelimit|realm always|never (receives|forwarded)|always use Basic|carry no Authorization|"
             r"every manifests|bypasses the account pool|values never forwarded|no Authorization/Cookie|structured errors|"
             r"CDN response|upstream (auth|registry)|client-visible|protected mode:|account mode w/ bogus|runtime-injected|"
             r"ACCESS_KEY value|no request bypasses"),
    ("pull", r"^(GET|HEAD|POST|OPTIONS|unknown path|/token|/v2/|tags/|redirect_to_|docker |ACCESS_KEY via|bad upstream credentials)|referrers endpoint answered"),
    ("mitm", r"saw (registry|auth)"),
]


def category(name):
    for cat, rx in CATEGORY_RULES:
        if re.search(rx, name):
            return cat
    return "other"


def write_summary(results, summary, exit_code):
    """Markdown for $GITHUB_STEP_SUMMARY (if set) + results.json."""
    known = [s.strip() for s in os.environ.get("DP_KNOWN_FAILURES", "").split(",") if s.strip()]
    for r in results:
        r["category"] = category(r["name"])
        r["known"] = (not r["ok"]) and any(k in r["name"] for k in known)
        r.setdefault("info", [])
    json.dump(results, open(os.path.join(LOGS, "results.json"), "w"), indent=1)
    if not os.environ.get("GITHUB_STEP_SUMMARY"):
        return
    lines = [f"## E2E (wrangler dev + mitmproxy MITM + docker pull) — exit {exit_code}", "",
             "| mode | pull | leak | mitm | known failures | blocking failures |", "|---|---|---|---|---|---|"]
    for mode in summary:
        rs = [r for r in results if r["mode"] == mode]
        def cnt(cat, ok=None):
            return sum(1 for r in rs if r["category"] == cat and (ok is None or r["ok"] == ok))
        known_n = sum(1 for r in rs if r["known"])
        blocking = [r for r in rs if not r["ok"] and not r["known"]]
        lines.append(f"| `{mode}` | {cnt('pull', True)}/{cnt('pull')} | {cnt('leak', True)}/{cnt('leak')} | "
                     f"{cnt('mitm', True)}/{cnt('mitm')} | {known_n} | **{len(blocking)}** |")
    blocking = [r for r in results if not r["ok"] and not r["known"]]
    if blocking:
        lines += ["", "### Blocking failures", ""] + [f"- `{r['mode']}` — **{r['name']}**" + (f"<br>{r['detail'][:300]}" if r["detail"] else "") for r in blocking]
    known_rs = [r for r in results if r["known"]]
    if known_rs:
        lines += ["", "### Known failures (listed in DP_KNOWN_FAILURES, not blocking)", ""] + [f"- `{r['mode']}` — {r['name']}" for r in known_rs]
    if exit_code == 2:
        lines += ["", "> ⚠️ Docker Hub **anonymous pull rate limit** was hit during this run (`429 TOOMANYREQUESTS`, `ratelimit-remaining: 0`). "
                      "This is shared-runner infrastructure, not the proxy. The workflow retries; account modes are not affected."]
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


def main():
    global installed_ips
    only = [x for x in os.environ.get("DP_MODES", "").split(",") if x]
    modes = {k: v for k, v in MODES.items() if not only or k in only}
    os.makedirs(LOGS, exist_ok=True)
    results = []
    summary = {}
    hub_rate_limited = False
    if not os.path.exists(MITMDUMP):
        log(f"setup error: mitmdump not found at {MITMDUMP} (set MITMDUMP or install into ~/.mitm)")
        sys.exit(3)
    if not os.access(WRANGLER, os.X_OK):
        log(f"setup error: wrangler not found at {WRANGLER} (run `npm ci` in {REPO} first)")
        sys.exit(3)
    ensure_ca()
    installed_ips = resolve_upstream_ips()
    log(f"repo: {REPO}")
    log(f"upstream IPs (informational; iptables rule is gid-scoped, not IP-scoped): {installed_ips}")
    log(f"real Docker Hub creds: {'yes' if HAVE_REAL_CREDS else 'no (account modes use bogus creds → pulls expected to fail)'}")
    mitm_start()
    iptables_rules("-A")
    try:
        for mode, m in modes.items():
            log(f"\n=== mode: {mode}  vars={sorted(k for k in m['vars'])} accounts={len(m.get('accounts') or [])}")
            cur_vars = m["vars"]
            configure_mode(m)
            open(CAPTURE, "a").close()
            offset = os.path.getsize(CAPTURE)
            worker_start()
            try:
                time.sleep(1)
                offset2 = os.path.getsize(CAPTURE)
                collected = run_probes(mode, m, results)
                time.sleep(2)  # let mitmdump flush trailing flows
                with open(CAPTURE, "rb") as src, open(os.path.join(LOGS, f"capture-{mode}.jsonl"), "wb") as dst:  # per-mode artifact
                    src.seek(offset2)
                    dst.write(src.read())
                info = analyse(mode, m, collected, offset2, results)
                hub_rate_limited = hub_rate_limited or info.get("hub_rate_limited", False)
                summary[mode] = info
            finally:
                worker_stop()
    finally:
        log("cleanup: removing iptables rules") if os.environ.get("DP_VERBOSE") else None
        iptables_rules("-D")
        log("cleanup: stopping mitm") if os.environ.get("DP_VERBOSE") else None
        mitm_stop()
        open(DEVVARS, "w").write("")
        log("cleanup: done") if os.environ.get("DP_VERBOSE") else None

    known = [s.strip() for s in os.environ.get("DP_KNOWN_FAILURES", "").split(",") if s.strip()]
    log("\n=== RESULTS")
    bad = 0
    cur = None
    for r in results:
        if r["mode"] != cur:
            cur = r["mode"]
            log(f"\n[{cur}]  upstream={summary.get(cur, {}).get('upstream_flows')} client={summary.get(cur, {}).get('client_flows')} cdn={summary.get(cur, {}).get('cdn_flows')}")
        is_known = (not r["ok"]) and any(k in r["name"] for k in known)
        tag = "ok  " if r["ok"] else ("KNOWN" if is_known else "FAIL")
        log(f"  {tag} [{category(r['name'])}] {r['name']}" + (f"   — {r['detail']}" if r["detail"] and (not r["ok"] or os.environ.get("DP_VERBOSE")) else ""))
        bad += 0 if (r["ok"] or is_known) else 1
    total = len(results)
    log(f"\n{total - bad - sum(1 for r in results if not r['ok'] and any(k in r['name'] for k in known))}/{total} checks passed, {bad} failed"
        + (f", {sum(1 for r in results if not r['ok']) - bad} known" if known and any(not r['ok'] for r in results) else ""))
    if hub_rate_limited:
        log("Docker Hub anonymous pull rate limit observed in this run (429 TOOMANYREQUESTS from registry-1.docker.io) — infrastructure flake")
    exit_code = 1 if bad else (2 if hub_rate_limited else 0)
    write_summary(results, summary, exit_code)
    sys.exit(exit_code)


if __name__ == "__main__":
    socket.setdefaulttimeout(60)
    if os.environ.get("DP_TRACE_AFTER"):
        import faulthandler
        faulthandler.dump_traceback_later(int(os.environ["DP_TRACE_AFTER"]), repeat=True)
    main()
