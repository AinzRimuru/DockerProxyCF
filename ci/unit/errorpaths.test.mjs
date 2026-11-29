// Unit checks for the error-code paths of src/index.js with a mocked upstream (no network, no docker). Run: node ci/unit/errorpaths.test.mjs
import path from 'node:path';
import { pathToFileURL } from 'node:url';
const mod = (await import(pathToFileURL(path.join(import.meta.dirname, '..', '..', 'src', 'index.js')).href)).default;

const ORIGIN = 'https://mirror.example';
const KEY = 'k';
let logLines = [];
const origErr = console.error;
console.error = (...a) => { logLines.push(a.join(' ')); };

function mockUpstream({ authStatus = 200, registryStatus = 200, registryAuth, throwOn = null, cdnStatus = 200 } = {}) {
  globalThis.fetch = async (input, init = {}) => {
    const url = new URL(typeof input === 'string' ? input : input.url);
    const h = new Headers(init.headers || {});
    if (url.host === 'auth.docker.io') {
      if (throwOn === 'auth') throw new TypeError('Network connection lost (secret internal detail)');
      if (authStatus !== 200) return new Response('{"errors":[{"code":"UNAUTHORIZED","detail":"secret-detail"}]}', { status: authStatus });
      return new Response(JSON.stringify({ token: 'tok-anon', expires_in: 300 }));
    }
    if (url.host === 'registry-1.docker.io') {
      if (throwOn === 'registry') throw new TypeError('fetch failed: ECONNRESET 10.0.0.1');
      if (registryStatus === 429) return new Response('{"errors":[{"code":"TOOMANYREQUESTS"}]}', { status: 429 });
      return new Response('{}', { status: registryStatus });
    }
    if (url.host.endsWith('docker.com')) {
      if (throwOn === 'cdn') throw new TypeError('connect ENOTFOUND cdn.internal');
      return new Response('blob', { status: cdnStatus });
    }
    throw new Error('unexpected host ' + url.host);
  };
}
async function jwt(scope) {
  const r = await mod.fetch(new Request(`${ORIGIN}/token?service=registry.docker.io&scope=${encodeURIComponent(scope)}`), { PROXY_TOKEN_KEY: KEY }, {});
  return (await r.json()).token;
}
async function call(path, env, headers = {}) {
  return mod.fetch(new Request(ORIGIN + path, { headers }), env, {});
}
const results = [];
function check(name, cond, detail = '') { results.push(cond); console.log(`${cond ? 'PASS' : 'FAIL'}  ${name}${detail ? '  — ' + detail : ''}`); }

// 1. protected+anon, auth.docker.io 500 → 502 UPSTREAM_TOKEN_FAILED, sanitized body, detail only in logs
{
  logLines = []; mockUpstream({ authStatus: 500 });
  const t = await jwt('repository:library/redis:pull');   // scope only used by this block (mint failures are negatively cached for 30s)
  const r = await call('/v2/library/redis/manifests/latest', { PROXY_TOKEN_KEY: KEY }, { authorization: 'Bearer ' + t });
  const body = await r.text();
  check('auth 500 → 502 UPSTREAM_TOKEN_FAILED', r.status === 502 && body.includes('"UPSTREAM_TOKEN_FAILED"'), `status=${r.status} body=${body}`);
  check('auth 500 → body has no upstream status/host text', !/500|auth\.docker\.io|token endpoint/.test(body), body);
  check('auth 500 → detail logged server-side', logLines.some(l => l.includes('UPSTREAM_TOKEN_FAILED') && l.includes('500')), logLines.join(' | '));
}
// 2. account mode, auth.docker.io 401 → 503 UPSTREAM_AUTH_FAILED (not 429), no creds/status in body
{
  logLines = []; mockUpstream({ authStatus: 401 });
  const env = { DH_USERNAME: 'alice-secret-user', DH_PASSWORD: 'pw-secret' };
  const r = await call('/v2/', env);
  const body = await r.text();
  check('bad creds → 503 UPSTREAM_AUTH_FAILED', r.status === 503 && body.includes('"UPSTREAM_AUTH_FAILED"'), `status=${r.status} body=${body}`);
  check('bad creds → no Retry-After (not a rate limit)', !r.headers.get('retry-after'), `retry-after=${r.headers.get('retry-after')}`);
  check('bad creds → body leaks neither creds nor upstream status', !/alice-secret-user|pw-secret|401|auth\.docker\.io/.test(body), body);
  check('bad creds → log has status but no username/password', logLines.some(l => l.includes('401')) && !logLines.join().includes('alice-secret-user') && !logLines.join().includes('pw-secret'), logLines.join(' | '));
}
// 3. mixed: account A gets 429 at registry (needs a valid token first), account B rejected → 429 wins
{
  logLines = []; let authCalls = 0;
  globalThis.fetch = async (input, init = {}) => {
    const url = new URL(typeof input === 'string' ? input : input.url);
    const h = new Headers(init.headers || {});
    if (url.host === 'auth.docker.io') { authCalls++; const basic = h.get('authorization'); return basic === 'Basic ' + btoa('good:pw') ? new Response(JSON.stringify({ token: 'tok-good', expires_in: 300 })) : new Response('{}', { status: 401 }); }
    if (url.host === 'registry-1.docker.io') return new Response('{}', { status: 429 });
    throw new Error('unexpected ' + url.host);
  };
  const env = { DB: { prepare: () => ({ bind: () => ({ all: async () => ({ results: [{ username: 'good', password: 'pw' }, { username: 'bad', password: 'nope' }] }), run: async () => ({}) }) }) } };
  const r = await call('/v2/', env);
  check('one 429 + one rejected → 429 TOOMANYREQUESTS with Retry-After', r.status === 429 && (await r.text()).includes('TOOMANYREQUESTS') && r.headers.get('retry-after') === '21600', `status=${r.status}`);
}
// 4. registry network error → 502 UPSTREAM_UNAVAILABLE (passthrough mode)
{
  logLines = []; mockUpstream({ throwOn: 'registry' });
  const r = await call('/v2/library/alpine/manifests/latest', {});
  const body = await r.text();
  check('registry fetch throws → 502 UPSTREAM_UNAVAILABLE, no ECONNRESET text', r.status === 502 && body.includes('"UPSTREAM_UNAVAILABLE"') && !body.includes('ECONNRESET') && !body.includes('10.0.0.1'), `status=${r.status} body=${body}`);
  check('registry fetch throws → underlying text only in logs', logLines.some(l => l.includes('ECONNRESET')), logLines.join(' | '));
}
// 5. CDN network error via /redirect_to_* → 502 JSON (was text 'upstream error: <msg>')
{
  logLines = []; mockUpstream({ throwOn: 'cdn' });
  const r = await call('/redirect_to_production.cloudflare.docker.com/x', {});
  const body = await r.text();
  check('CDN fetch throws → 502 UPSTREAM_UNAVAILABLE JSON, no ENOTFOUND text', r.status === 502 && body.includes('"UPSTREAM_UNAVAILABLE"') && !body.includes('ENOTFOUND'), `status=${r.status} body=${body} ct=${r.headers.get('content-type')}`);
}
// 6. /token passthrough with auth.docker.io unreachable → 502 UPSTREAM_UNAVAILABLE (was 502 'proxy error: <msg>')
{
  logLines = []; mockUpstream({ throwOn: 'auth' });
  const r = await call('/token?service=registry.docker.io', { DH_USERNAME: 'u', DH_PASSWORD: 'p' });
  const body = await r.text();
  check('/token passthrough unreachable → 502 UPSTREAM_UNAVAILABLE JSON, no "proxy error:" prefix', r.status === 502 && body.includes('"UPSTREAM_UNAVAILABLE"') && !body.includes('proxy error') && !body.includes('Network connection lost'), `status=${r.status} body=${body}`);
}
// 7. happy path regression: protected+anon still 200
{
  mockUpstream({});
  const t = await jwt('repository:library/alpine:pull');
  const r = await call('/v2/library/alpine/manifests/latest', { PROXY_TOKEN_KEY: KEY }, { authorization: 'Bearer ' + t });
  check('regression: protected+anon manifest → 200', r.status === 200, `status=${r.status}`);
}
// 8. /redirect_to_<cdn>/* must not forward the client's Authorization / Cookie to the CDN (CDN uses signed URLs)
{
  let seen = null;
  globalThis.fetch = async (input, init = {}) => {
    const u = new URL(typeof input === 'string' ? input : input.url);
    seen = { host: u.host, headers: [...new Headers(init.headers || {}).entries()] };
    return new Response('blob', { status: 200 });
  };
  const r = await call('/redirect_to_production.cloudflare.docker.com/x?sig=1', {}, { authorization: 'Bearer proxy-jwt-value', cookie: 'session=abc', accept: '*/*', range: 'bytes=0-99' });
  const names = seen.headers.map(([k]) => k.toLowerCase());
  check('CDN redirect path: Authorization and Cookie are not forwarded', r.status === 200 && !names.includes('authorization') && !names.includes('cookie'), `headers=${names}`);
  check('CDN redirect path: Accept/Range still forwarded', names.includes('accept') && names.includes('range'), `headers=${names}`);
}
// 9. upstream request headers are an allowlist: client Cookie / X-Access-Key / cf-* / via / baggage never reach the registry,
//    client Authorization is kept only on the passthrough paths (non-protected /v2, /token) and never in protected mode
{
  const seen = [];
  globalThis.fetch = async (input, init = {}) => {
    const u = new URL(typeof input === 'string' ? input : input.url);
    seen.push({ host: u.host, path: u.pathname, headers: [...new Headers(init.headers || {}).entries()].map(([k, v]) => [k.toLowerCase(), v]) });
    if (u.host === 'auth.docker.io') return new Response(JSON.stringify({ token: 'tok-anon', expires_in: 300 }));
    return new Response('{}', { status: 200 });
  };
  const client = { authorization: 'Bearer client-dockerhub-token', cookie: 'session=abc', 'x-access-key': 'leak', 'cf-connecting-ip': '1.2.3.4', via: '1.1 x', baggage: 'trigger=api', referer: 'http://proxy/v2/x', accept: 'application/vnd.oci.image.index.v1+json', 'user-agent': 'docker/29', range: 'bytes=0-9', 'accept-encoding': 'gzip' };
  const names = (s) => s.headers.map(([k]) => k);
  await call('/v2/library/alpine/manifests/latest', {}, client);              // passthrough → registry
  const t = await jwt('repository:library/alpine:pull');                      // valid proxy JWT for the protected request
  await call('/v2/library/alpine/manifests/latest', { PROXY_TOKEN_KEY: KEY }, { ...client, authorization: 'Bearer ' + t });  // protected (no account) → registry with Worker-minted Bearer
  await call('/token?service=registry.docker.io&scope=repository:library/alpine:pull', {}, client);  // /token passthrough → auth.docker.io
  const passthrough = seen[0];
  const prot = seen.find((s) => s.host === 'registry-1.docker.io' && s !== passthrough);
  const token = seen.find((s) => s.host === 'auth.docker.io' && names(s).includes('user-agent'));  // client-driven passthrough carries the client UA, Worker mints do not
  const junk = (s) => names(s).filter((k) => ['cookie', 'x-access-key', 'cf-connecting-ip', 'via', 'baggage', 'referer'].includes(k));
  check('passthrough /v2: client Authorization kept, junk headers dropped, accept-encoding forced to identity',
    passthrough.headers.find(([k]) => k === 'authorization')?.[1] === 'Bearer client-dockerhub-token' && junk(passthrough).length === 0 && passthrough.headers.find(([k]) => k === 'accept-encoding')?.[1] === 'identity' && names(passthrough).includes('range'),
    `headers=${names(passthrough)}`);
  check('protected /v2: client proxy JWT NOT forwarded upstream (Worker sets its own Bearer)', !junk(prot).length && !(prot.headers.find(([k]) => k === 'authorization')?.[1] || '').includes(t) && (prot.headers.find(([k]) => k === 'authorization')?.[1] || '').startsWith('Bearer tok-'),
    `headers=${names(prot)}`);
  check('/token passthrough: client Authorization kept (own Docker Hub creds), junk dropped', token.host === 'auth.docker.io' && token.headers.find(([k]) => k === 'authorization')?.[1] === 'Bearer client-dockerhub-token' && junk(token).length === 0, `headers=${names(token)}`);
}
// 10. `?key=<ACCESS_KEY>` is accepted by the proxy but never leaks into upstream URLs; other query params are preserved
{
  const seen = [];
  globalThis.fetch = async (input) => {
    const u = new URL(typeof input === 'string' ? input : input.url);
    seen.push(u.href);
    return u.host === 'auth.docker.io' ? new Response(JSON.stringify({ token: 'tok', expires_in: 300 })) : new Response('{}', { status: 200 });
  };
  await call('/v2/library/alpine/manifests/latest?key=SECRET&ns=docker.io', {});                                       // passthrough → registry
  await call('/token?service=registry.docker.io&scope=repository:library/alpine:pull&key=SECRET', {});               // /token passthrough → auth.docker.io
  await call('/redirect_to_production.cloudflare.docker.com/x?sig=abc&key=SECRET', {});                               // CDN
  check('?key= never reaches upstream URLs; other params preserved',
    seen.length === 3 && seen.every((h) => !h.includes('SECRET')) && seen[0].includes('ns=docker.io') && seen[1].includes('scope=repository') && seen[2].includes('sig=abc'),
    seen.join(' | '));
}
// 11. OCI 1.1 referrers endpoint is in scope: protected mode mints a token for it, shorthand names are rewritten, account mode uses the pool
{
  const seen = [];
  globalThis.fetch = async (input, init = {}) => {
    const u = new URL(typeof input === 'string' ? input : input.url);
    seen.push({ host: u.host, path: u.pathname, auth: new Headers(init.headers || {}).get('authorization') || '' });
    if (u.host === 'auth.docker.io') return new Response(JSON.stringify({ token: 'tok-' + (new Headers(init.headers || {}).get('authorization') ? 'acct' : 'anon'), expires_in: 300 }));
    return new Response('{"manifests":[]}', { status: 200, headers: { 'content-type': 'application/vnd.oci.image.index.v1+json' } });
  };
  const t = await jwt('repository:library/alpine:pull');
  let r = await call('/v2/library/alpine/referrers/sha256:abc', { PROXY_TOKEN_KEY: KEY }, { authorization: 'Bearer ' + t });
  check('protected: /v2/<repo>/referrers/<digest> → 200, upstream called with Worker-minted anonymous Bearer', r.status === 200 && seen.at(-1).path === '/v2/library/alpine/referrers/sha256:abc' && seen.at(-1).auth === 'Bearer tok-anon', `status=${r.status} upstream=${JSON.stringify(seen.at(-1))}`);
  const t2 = await jwt('repository:alpine:pull');
  r = await call('/v2/alpine/referrers/sha256:abc', { PROXY_TOKEN_KEY: KEY }, { authorization: 'Bearer ' + t2 });
  check('protected: shorthand /v2/alpine/referrers/<digest> → rewritten to library/alpine, proxy JWT scope accepted', r.status === 200 && seen.at(-1).path === '/v2/library/alpine/referrers/sha256:abc', `status=${r.status} upstream=${JSON.stringify(seen.at(-1))}`);
  r = await call('/v2/library/alpine/referrers/sha256:abc', { DH_USERNAME: 'u', DH_PASSWORD: 'p' });
  check('account mode: referrers goes through the account pool (account token, not anonymous passthrough)', r.status === 200 && seen.at(-1).auth === 'Bearer tok-acct', `status=${r.status} upstream=${JSON.stringify(seen.at(-1))}`);
}
// 12. mint failures are negatively cached: a burst of client retries does not hammer auth.docker.io
{
  let authCalls = 0;
  globalThis.fetch = async (input) => {
    const u = new URL(typeof input === 'string' ? input : input.url);
    if (u.host === 'auth.docker.io') { authCalls++; return new Response('{}', { status: 401 }); }
    return new Response('{}', { status: 200 });
  };
  const env = { DH_USERNAME: 'neg-user', DH_PASSWORD: 'nope' };
  const statuses = [];
  for (let i = 0; i < 6; i++) statuses.push((await call('/v2/', env)).status);
  check('bad credentials: 6 requests → auth.docker.io hit once (negative cache), every answer 503 UPSTREAM_AUTH_FAILED', authCalls === 1 && statuses.every((s) => s === 503), `authCalls=${authCalls} statuses=${statuses}`);
}
console.error = origErr;
console.log(`\n${results.filter(Boolean).length}/${results.length} passed`);
process.exit(results.every(Boolean) ? 0 : 1);
