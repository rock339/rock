# P5 verification

P5 adds the persistent control plane and the web console:

- SQLite store (pure Go `modernc.org/sqlite`) for users, sessions, audit,
  settings and API tokens; argon2id password hashing.
- First-run administrator setup, login/logout, password change, one-time
  recovery codes, session listing/revocation, login lockout, audit log.
- v1 REST surface with bearer/cookie auth, CSRF, unified error envelope,
  cursor pagination, config sources with `If-Match`, rules/trace, DNS
  cache/query/log, tokens, and SSE for events/logs/DNS.
- `dns.listen` implemented as an explicit UDP+TCP listener feeding the same
  DNS handler.
- Embedded Vue 3 console served at `/ui/`, using only `--ds-*` tokens.

## Executed (real output)

| Step | Command | Result |
|---|---|---|
| Build/vet | `go build ./...`, `go vet ./...` | PASS |
| Go tests | `go test ./...` | PASS, 17 packages, 133 test functions |
| Noui build | `go build -tags noui -o bin/rock-noui ./cmd/rock` | PASS |
| Noui tests | `go test -tags noui ./...` | PASS (console asset assertions skip) |
| Frontend unit | `cd web && npm test` | PASS, 12 tests |
| P5 example | `./bin/rock validate -c examples/p5.conf` | PASS (see below) |
| OpenAPI | `node -e "require('yaml').parse(...)"` | PASS, 38 paths |
| API smoke | `rock run --api-only` + curl | PASS (see below) |
| dns.listen smoke | UDP/TCP queries through the listener | PASS (see below) |
| Browser E2E | `node e2e/smoke.mjs` via puppeteer-core | PASS, 0 console/page errors |

```
$ ./bin/rock validate -c examples/p5.conf
ok: 1 rules, 2 match sets, 0 LPM prefixes, 0 LPM tries
outbounds: block=1, direct=0, must_direct=0, proxy=2, socks=3
dns upstreams: alidns(udp), googledns(tls)
revision: ab22326ad9c40ca4

$ ./bin/rock-noui version
rock 0.1.0-p5
```

### API smoke (fresh `--state-dir`, final binary)

Discovery before setup:

```json
{"api":"rock","auth":{"mode":"password","setup_required":true,...},
 "capabilities":{"accounts":true,"audit":true,"config_write":true,
 "dns":true,"settings":true,"tokens":true,"web_ui":true,...},
 "docs":{"openapi":"/api/openapi.yaml","ui":"/ui/"},"version":"0.1.0-p5"}
```

`POST /api/v1/auth/setup` returned `201` with the administrator, a 43-byte
session token, CSRF token and a one-time recovery code. Subsequent calls:

```
GET  /api/v1/auth/me        -> {"name":"admin","scope":"admin","via":"cookie",...}
GET  /api/v1/settings       -> {"auth":{"login_max_failures":5,...},
                                "dns":{"upstreams":{...}},"groups":[],
                                "restart_required":[]}
GET  /api/v1/dns/log?limit=2-> {"items":[{"name":"blocked.reject.example",
                                "qtype":1,"rejected":true,"duration_ns":14901,
                                "time":1797277730},...]}
PUT  /settings (no CSRF)    -> 403 {"error":{"code":"permission_denied",
                                "message":"CSRF token missing or invalid",...}}
PUT  /config/sources/main   -> 409 (stale If-Match)
```

`POST /operations/reload` returned
`{"id":"xENJH9tDevg","kind":"reload","status":"done","revision":"7798b08c..."}`.
`GET /api/openapi.yaml` served the embedded contract; `GET /ui/` returned
`200 text/html`, `/ui/vendor/vue.global.prod.js` 174794 bytes.

### dns.listen smoke (real bind, UDP+TCP)

A local fake upstream answered `A 203.0.113.7`; `dns.listen` was
`127.0.0.1:15353`:

```
udp example.com {'rcode': 0, 'answers': 1, 'size': 56}
tcp example.com {'rcode': 0, 'answers': 1, 'size': 56}
udp blocked.reject.example {'rcode': 5, 'answers': 0, 'size': 40}
tcp blocked.reject.example {'rcode': 5, 'answers': 0, 'size': 40}
```

`rcode 5` is `REFUSED` from `qname(suffix: reject.example) -> reject`; both
transports share the same routing table and cache. An explicit listener has no
original destination, so `asis` returns SERVFAIL instead of looping back into
the listener; `rock run` prints a warning when the request fallback is `asis`.

### Browser E2E (headless Chrome, real UI)

Fresh state dir, setup → dashboard → settings save → config validate → account
→ DNS → logout → login:

```json
{
  "setupTitle": "创建管理员",
  "recoveryLength": 19,
  "navCount": 8,
  "navMinHeight": 44,
  "fontVariantNumeric": "tabular-nums",
  "accent": "#1b5e9e",
  "who": "admin · admin",
  "overviewHasCards": true,
  "toastText": "登录设置已保存",
  "settingsHasAuth": true,
  "deleteButtonWidth": 64,
  "deleteButtonText": "删除",
  "configValid": "ok",
  "accountHasSessions": true,
  "dnsHasUpstreams": true,
  "reloginOK": "admin · admin",
  "errors": []
}
```

Screenshots captured from that run:

![overview](p5/dashboard.png)

![settings](p5/settings.png)

Reproduce (requires Node and a Chrome/Chromium binary):

```sh
./bin/rock run -c examples/p5.conf --api-only --state-dir /tmp/rock-e2e &
cd web && npm install
E2E_BASE=http://127.0.0.1:19527 CHROME_PATH=/usr/bin/google-chrome npm run e2e
```

Set `api.config_write: true` in the config to exercise the config-source
editor; the run above used a copy with `config_write: true`.

## Automated coverage

`internal/api` (httptest):

- discovery modes and setup-required transition; setup 201/409; setup peer
  restriction unit test (`127/8`, RFC1918, link-local vs public).
- login success/failure, lockout `429` with `Retry-After`, audit entries.
- cookie sessions with CSRF `403`/`200`, bearer session tokens without CSRF,
  `Secure` + `HttpOnly` cookie over `httptest.NewTLSServer`.
- password change revoking other sessions; recovery code reset + rotation.
- session list/revoke; token create/list/use/delete and read-vs-write scope.
- settings auth bounds, group policy validation, upstream URL validation,
  `restart_required`.
- config GET/PUT with missing/stale `If-Match` (409), validation 422,
  reload operation and operation lookup, `config_write=false` 403.
- rules listing and routing trace; method/capability error codes.
- DNS upstreams/cache/query/log, capability 501 paths, SSE `/events` and
  `/logs` (real event delivery), audit pagination, OpenAPI and UI assets.

Other packages: `store` (users/sessions/audit/settings/tokens/login failures),
`auth` (argon2id round trip, policy, recovery codes), `dns` (listen UDP/TCP,
reject/asis behavior, query events), `cli` (config validation, backup/rollback,
stored overrides, topology guard, revision hashing), `web` (embedded assets,
`--ds-*` tokens, 44px hit targets, tabular numerals, no gradients/3D/glass,
Vue-only local imports). Frontend `web/test/lib.test.js` covers formatting and
settings/upstream/group validation.

## Implemented semantics and boundaries

- Passwords: argon2id, 64 MiB / 3 passes / 4 lanes. Minimum 8 characters.
- Sessions: 12h default, sliding on activity (60s granularity), HttpOnly +
  SameSite=Strict; `Secure` when the request is TLS or `X-Forwarded-Proto:
  https`. CSRF double-submit for cookie writes.
- Login lockout: default 5 failures per username+IP for 5 minutes, configurable
  in settings; recovery attempts use the same counters with a `recover:` key.
- Recovery codes are one-time, rotated on use/regeneration, stored only as
  argon2id hashes; password reset revokes all sessions.
- API tokens store SHA-256 of the plaintext, are shown once, and cannot exceed
  the creating principal's scope.
- Settings are persisted and layered over the config file on start/reload.
  DNS upstream URLs apply live (same names); outbound group changes are
  persisted but return `restart_required` because `proxy.Router` is built at
  startup, and reload rejects topology changes instead of silently ignoring
  them.
- `dns.listen` changes require a restart; reload reports this explicitly.
- Audit records auth, token, settings, DNS cache and config/reload actions.

## Not executed, and why

1. **Kernel datapath / verifier / tc / tproxy / real forwarding**: this sandbox
   has no `CAP_BPF`/`CAP_NET_ADMIN`/`CAP_SYS_ADMIN` and no
   `/sys/kernel/btf/vmlinux`. `rock run` without `--api-only` still stops at
   `ip netns add`/map create, exactly as documented in P1/P2. On a privileged
   host run:

   ```sh
   sudo ./bin/rock doctor -c examples/p5.conf
   sudo ./bin/rock run -c examples/p5.conf
   sudo ip netns exec rockns ss -lntup
   ```

   No verifier, attachment or forwarding result is claimed here.
2. **Public DoT/DoH upstreams**: egress is blocked in this container; P4 records
   the timeout output and the in-process TLS tests. The P5 DNS listener smoke
   uses a local fake upstream, not a public resolver.
3. **OpenWrt package/procd/fw4 and Debian packaging**: not part of P5; no
   install was performed on those platforms.
4. **Performance**: no pps/latency/RSS numbers. The UI shows live counters but
   no benchmark was run.
5. **Browser E2E in CI**: the run above used headless Chrome locally via
   puppeteer-core. CI needs a Chrome binary and `npm install`; the Node unit
   tests (`npm test`) need neither.
6. **Go race detector**: not run. This sandbox builds with `CGO_ENABLED=0` and
   has no C compiler, so `go test -race` fails with
   `-race requires cgo`. On a machine with gcc:

   ```sh
   CGO_ENABLED=1 go test -race ./internal/api ./internal/dns ./internal/store
   ```

