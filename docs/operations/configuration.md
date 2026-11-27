# Configuration reference

> **Reference** — every environment variable the PayProbe services read, what it
> does, and its default. Set these at deploy time (compose `environment:`, k8s
> env, or your secret manager). The portal's **Settings → System** panel shows
> the resulting posture read-only, so you can confirm a deployment matches this
> table without shelling in.

Conventions: defaults in **bold** are what you get when the variable is unset.
"Dev" means `PAYPROBE_ENV` is one of `dev`, `development`, `test`, `local`.

## Environment mode

| Variable | Default | Effect |
|---|---|---|
| `PAYPROBE_ENV` | **unset** (treated as prod) | `dev`/`test`/etc. relaxes fail-closed behaviour (auth gate, durable storage, code gating). Anything else (or unset) is treated as production: secure-by-default. |

## Authentication

Set the same `AUTH_JWT_SECRET` on the auth-service (which signs) and on every
verifier (orchestrator, scenario-service) so tokens validate locally.

| Variable | Service(s) | Default | Effect |
|---|---|---|---|
| `AUTH_JWT_SECRET` | auth, orchestrator, scenario | — (required in prod) | HS256 signing/verification secret. |
| `AUTH_JWT_PUBLIC_KEY` | orchestrator | — | RS256 public key (PEM) — alternative to the shared secret. |
| `API_TOKEN` | orchestrator, scenario | — | Optional static bearer accepted alongside JWTs (service-to-service). |
| `AUTH_TOKEN_TTL_SEC` | auth | **3600** | Access-token lifetime (seconds). |
| `AUTH_JWT_ISSUER` | auth | **payprobe-auth** | `iss` claim written + checked. |
| `AUTH_ADMIN_USER` | auth | **admin** | Bootstrap admin username (first start only). |
| `AUTH_ADMIN_PASSWORD` | auth | dev: **admin**; prod: unset ⇒ no seed user | Bootstrap admin password. |
| `AUTH_DB` | auth | **/data/auth.db** | SQLite path for the user store. |
| `AUTH_DEMO_LOGIN` | auth | **unset** (off) | `username:password` the login page pre-fills for a public demo (`GET /demo-login`). |
| `AUTH_PROXY_HEADER` | auth | **unset** (off) | Sign-in by a trusted front door: the header an authenticating proxy sets (e.g. APISIX openid-connect's `X-Userinfo`). `GET /proxy-login` turns it into a token and the portal signs straight in. Trusted only because the proxy is the only way in — see the [auth-service README](../../packages/auth-service/README.md). |
| `AUTH_PROXY_HEADER_FORMAT` | auth | **userinfo-base64-json** | `userinfo-base64-json` (base64 of the OIDC userinfo JSON) or `plain` (the value is the username). |
| `AUTH_PROXY_USERNAME_CLAIMS` | auth | **preferred_username,email,sub** | Userinfo claims tried in order for the username. |
| `AUTH_PROXY_ROLES` | auth | **operator** | Roles a proxy-signed person gets (a stored user of that name keeps its own). |
| `AUTH_PROXY_PROJECTS` | auth | **empty** | `project_ids` a proxy-signed person gets (a stored user of that name keeps its own). |

The gate **fails closed**: outside dev, a request with no valid credential gets
401, and if *no* auth is configured at all the service returns 503 rather than
serving openly.

## Code-node sandbox

`code` nodes run user Python/JS. See [Code step](../scenarios/code-step.md).

| Variable | Default | Effect |
|---|---|---|
| `PAYPROBE_CODE_SANDBOX` | **auto** | `auto`: network-isolate (Linux netns) when the kernel allows, run without it otherwise. `strict`: require isolation — refuse to run if unavailable (use for untrusted authors). `off`: no isolation (trusted authors only). |
| `PAYPROBE_ALLOW_UNAUTH_CODE` | **unset** | When auth is off *and* no sandbox is active, `/nodes/execute` refuses code nodes. Set to `1` to allow them anyway (trusted local dev only). |

A network namespace blocks egress (SSRF/exfiltration) but does **not** isolate
filesystem reads — run under nsjail/gVisor for fully untrusted multi-tenant code.

## Run state & scaling

| Variable | Default | Effect |
|---|---|---|
| `RUN_DB` | dev: `:memory:`; prod: **/data/runs.db** | Run-registry SQLite path. Persist on a volume so restarts/replicas keep history. WAL mode is enabled for file DBs. |
| `RUN_DB_PATH` | **/data/runs.db** | Default file used in prod when `RUN_DB` is unset. |
| `REDIS_URL` | — | Enables the Redis event backbone, load bus, and cross-replica run control (observe/cancel/stop any run from any replica). Without it the orchestrator is single-node. |
| `SCENARIO_API_URL` | **http://scenario-service:8000** | Where the orchestrator fetches scenarios. |
| `AUTH_API_URL` | **http://auth-service:8300** | Used by the `/status` aggregator. |
| `PAYPROBE_LOAD_EXTERNAL_WORKERS` | — | `1` disables in-process load-worker fallback (true distributed fleet only). |
| `DISABLE_SCHEDULER` | — | `1` turns off the scheduled-run loop. |
| `PAYPROBE_RUN_FIXTURES` | **1** | ADR-0012. On: `POST /runs` accepts `fixtures: {before: [scenario ids], after: [scenario ids]}`; `before` fixtures run once after phase 1 (a failure BLOCKs every scenario and fails the run), `after` fixtures run once after phase 3 in a `finally` (also on cancel) and never change the verdict; outcomes land under `summary.fixtures`, the sign-off report and provenance, never in gate percentages. `0` is the escape hatch: a request naming fixtures is refused with 400 (never silently run without them). |
| `PAYPROBE_ISO8583_FORMAT_ENCODING` | **1** | ADR-0011. On: a simulator bound to a Message Format also takes the format's wire `encoding` profile (`ascii`, `binary`, or an axis dict: binary bitmap / BCD / EBCDIC / raw binary / BCD or binary length indicators), so a dialect declared binary really binds binary; a legacy `framing.encoding` text codec is dropped from the config, and a format whose encoding disagrees with the config's own is refused with a 400. `0` is the escape hatch: only the DE table and presence matrix bind (pre-ADR posture) and the disagreement is logged, not refused. |

## Listeners

| Variable | Service(s) | Default | Effect |
|---|---|---|---|
| `PAYPROBE_LISTEN_HOST` | orchestrator, worker | **127.0.0.1** | Bind address for every listener PayProbe starts (simulators, participant-flow listeners, `python -m worker.responder`) whose config names no host. `127.0.0.1` is reachable from the same machine only; set `0.0.0.0` so clients outside the container can connect. A host named in the config always wins. |
| `PAYPROBE_ADVERTISED_HOST` | orchestrator | **127.0.0.1** | Host the portal pre-fills when it suggests where to dial a PayProbe listener (the playground's raw target), e.g. the name the deployment publishes the listener ports under. Surfaced under `network` in `/system`. |

Listener ports are not drawn from a range: a listener binds its connection's
or simulator's fixed `port` (network instances take `port`, `port + 1`, …), or
an OS-chosen free port when that is `0`/unset. To publish listeners from a
container, give them fixed ports and publish those.

## Observability

See [Observability](./observability.md).

| Variable | Default | Effect |
|---|---|---|
| `OTEL_EXPORTER_OTLP_ENDPOINT` | — | Enables OTLP tracing export (requires the OTel SDK installed). No-op when unset. |
| `CORS_ORIGINS` | localhost dev origins | Comma-separated browser origins allowed to call the service. |

Every service exposes `/health` (liveness), `/ready` (readiness), and
`/metrics` (Prometheus). The orchestrator adds `/status` (dependency aggregator)
and `/system` (this configuration's runtime posture, read by the portal).

## Secrets handling

Secrets (`AUTH_JWT_SECRET`, `API_TOKEN`, provider API keys) are read from the
environment. For production, inject them from a secret manager (Vault, AWS/GCP
secret manager, k8s Secrets) rather than committing them to a `.env` file. The
compose defaults (`dev-insecure-change-me`, `admin`/`admin`) are for local use
only — the **Settings → System** panel flags when you're still running them.

Key material inside **simulator and connection configs** (`mac.key`, `cvk`, `pvk`,
`mdk`, `bdk`, `session_key`, …) should be written as `${key.NAME}` references to
the test-data registry: the orchestrator resolves them through the service-gated
material endpoint when a simulator starts (ADR-0013), so the value never sits in
a config. Inline values still work but are treated as secrets: encrypted at rest
by `PAYPROBE_SECRET_KEY` and masked (`••••` + fingerprint) in every API read.
