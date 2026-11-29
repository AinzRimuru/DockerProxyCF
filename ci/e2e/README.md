# E2E：真实 `docker pull` + 自签 MITM 解包验证

`.github/workflows/ci-e2e.yml` 在 GitHub runner 上跑 `ci_e2e.py`，对每一种鉴权组合做两件事：

1. **拉取要能用**：显式 `docker pull 127.0.0.1:8787/library/alpine`、简写 `127.0.0.1:8787/busybox`（走 `rewriteOfficialImage`）、
   `registry-mirrors` 方式 `docker pull hello-world`；外加 `/v2/` ping、token 流程、manifest HEAD/GET、tags、OCI referrers、
   blob 307 → `/redirect_to_*` → 内容 sha256 校验、`docker login`（ACCESS_KEY 模式）。
2. **header 不能泄露**（MITM 解密后逐条断言）：
   - 客户端可见响应：不含账号/密码、`ACCESS_KEY`、`PROXY_TOKEN_KEY`、Worker 内部取到的真实 Docker Hub token；
     `docker-ratelimit-source`/`ratelimit-*` 已剥离；401 challenge 的 realm 指向代理自身；5xx 只有结构化 `errors[].code`。
   - 发往 Docker Hub：auth.docker.io 只能看到配置账号的 Basic（账号模式）或什么都不带（匿名模式）；registry 永远看不到
     proxy JWT / Basic / `ACCESS_KEY` / 客户端 `Cookie` / `cf-*` / `x-forwarded-*` / `via`；CDN 回源不带 Authorization/Cookie。
   - 探针请求故意携带 `CI-LEAK-*` 标记的 `Cookie`、`X-Access-Key`、`CF-*`、`Via` 等合成头，以及 `?key=<ACCESS_KEY>`，
     任何标记值出现在上游请求里都算泄露。

## 原理（为什么能解开 workerd 的 TLS）

```
docker / 探针 ─http─▶ mitmdump :8787 (reverse, keep_host_header) ─▶ workerd :8788 (wrangler dev)
workerd (gid wrkmitm) ─:443─▶ iptables nat OUTPUT REDIRECT ─▶ mitmdump :18081 (transparent) ─TLS─▶ Docker Hub / CDN
```

- workerd 不支持 `HTTPS_PROXY`，但 **miniflare 会把 `NODE_EXTRA_CA_CERTS` 作为 `trustedCertificates` 写进 workerd 的
  `tlsOptions`**，所以启动 wrangler 时指向 mitmproxy 的自签 CA，workerd 就接受 mitm 签发的叶子证书。
- iptables 按 **gid** 匹配（`sg wrkmitm -c "wrangler dev …"`），一条规则截获且仅截获 Worker 的出站 :443；
  不依赖 Docker Hub / CDN 的 IP（会轮换），mitmdump 自身也不会回环。
- docker 守护进程对 `127.0.0.1` 不走 HTTP 代理，所以客户端侧用 mitmdump reverse 模式摆在前面，
  `keep_host_header=true` 保证 Worker 看到的 `Host` 仍是 `127.0.0.1:8787`（否则 realm / Location 会指到 8788）。
- workerd 会按客户端 `Accept-Encoding: gzip` 压缩响应（docker 客户端会触发），抓包保留原始字节、分析时解压后再扫描。

## 本地 / 服务器手动运行

```bash
# 依赖：Node 22+（npm ci 装 wrangler 4）、python3 + venv、docker、sudo（iptables / daemon.json）
npm ci
python3 -m venv ~/.mitm && ~/.mitm/bin/pip install mitmproxy
sudo groupadd --system wrkmitm && sudo usermod -aG wrkmitm "$USER"
# /etc/docker/daemon.json：insecure-registries 加 127.0.0.1:8787，registry-mirrors 设 http://127.0.0.1:8787，然后
sudo systemctl restart docker
python3 ci/e2e/ci_e2e.py                 # 全部模式；首次运行自动生成 ~/.mitm/ca 的自签 CA
DP_MODES=passthrough,protected-anon python3 ci/e2e/ci_e2e.py
```

| 环境变量 | 作用 |
| --- | --- |
| `CI_DH_USER` / `CI_DH_PASS` | **专用** Docker Hub 测试账号 + 只读 PAT。提供后账号模式额外断言拉取成功；不提供则用假凭据，只断言失败路径与头部卫生 |
| `DP_MODES` | 逗号分隔，限定模式：`passthrough, single-account, pool, protected-anon, protected-access, protected-single, protected-pool-access` |
| `DP_KNOWN_FAILURES` | 逗号分隔的检查名子串；命中的失败记为 *known*，不让运行失败（修复期间渐进引入用）。CI 中由仓库变量 `E2E_KNOWN_FAILURES` 提供 |
| `DP_VERBOSE=1` | 实时打印每条断言 |
| `DP_SKIP_DOCKER=1` | 跳过 docker pull，只跑 HTTP 探针 |
| `MITMDUMP` / `MITM_CA_DIR` | 覆盖 mitmdump 路径 / CA 目录（默认 `~/.mitm/bin/mitmdump`、`~/.mitm/ca`） |
| `GITHUB_STEP_SUMMARY` | 设置后追加 Markdown 汇总（Actions 自动提供） |

退出码：`0` 全部通过 · `1` 断言失败 · `2` 撞上 Docker Hub 匿名限流（workflow 会重试）· `3` 环境缺失。

产物（`ci/e2e/logs/`，CI 中作为 artifact 上传）：`capture-<mode>.jsonl`（每个模式的完整请求/响应头 + 小 body）、
`results.json`（逐条断言）、`wrangler-dev.log`、`mitm-*.log`。

## 模式矩阵

| 模式 | `.dev.vars` | D1 | 无真实账号时 |
| --- | --- | --- | --- |
| passthrough | — | — | 拉取成功；客户端拿到真实匿名 token（设计如此） |
| single-account | `DH_USERNAME/PASSWORD` | — | 取 token 失败 → `503 UPSTREAM_AUTH_FAILED`；只断言失败路径 |
| pool | — | 2 账号 | 同上 |
| protected-anon | `PROXY_TOKEN_KEY` | — | 拉取成功（PR #1 修复的场景）；客户端只见 HS256 proxy JWT |
| protected-access | `+ ACCESS_KEY` | — | 拉取成功；`docker login` 错误密码必须失败 |
| protected-single | `PROXY_TOKEN_KEY` + 单账号 | — | 同账号模式 |
| protected-pool-access | `PROXY_TOKEN_KEY` + `ACCESS_KEY` | 2 账号 | 同账号模式 |

D1 绑定只在账号池模式生成：绑定了 D1 但表为空时 Worker 会返回 `503 no docker hub accounts available` 而不是回退匿名。

## 单元检查

`ci/unit/errorpaths.test.mjs` 用 mock 上游覆盖错误码路径（auth.docker.io 401/500、registry/CDN/auth 网络异常、`/token` 透传异常、
混合 429 + 凭据被拒），断言响应体不含上游状态码/主机名/账号/底层异常文本而日志里有；`node ci/unit/errorpaths.test.mjs`，1 秒内跑完，
对应 workflow 里的 `unit` job。


## CI 稳定性

- Docker Hub 匿名额度 `100;w=3600`（每 IP 每小时）：匿名 job 每次约 10 次 manifest 拉取，共享 runner IP 可能撞限 →
  脚本识别到上游 429 "pull rate limit" 时退出码 2，workflow 等 90s 重试，最多 3 次；账号模式不受影响。
- 账号模式的 secret 只在非 fork 的 PR / push 上注入。
