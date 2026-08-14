# Durable alert-triggered investigations

## Status

Implemented. The HTTP surface is opt-in with `AURA_ENABLE_INVESTIGATIONS=true`.

## Purpose

AURA's chat and A2A surfaces execute agents, but neither is an incident control
plane. Durable investigations add the lifecycle around the existing agent,
orchestration, MCP, HITL, scratchpad, and telemetry primitives:

```text
normalized alert -> idempotent durable record -> queued background execution
                 -> evidence/hypothesis/action ledger -> cited report
```

An investigation is independent of every HTTP subscriber. Closing the create
response or event stream does not cancel execution.

## API

The Aura-native API lives outside the OpenAI-compatible `/v1` namespace:

```text
POST  /aura/v1/investigations
GET   /aura/v1/investigations
GET   /aura/v1/investigations/{id}
GET   /aura/v1/investigations/{id}/timeline
GET   /aura/v1/investigations/{id}/events
GET   /aura/v1/investigations/{id}/report
GET   /aura/v1/investigations/{id}/approvals/{decision_id}
POST  /aura/v1/investigations/{id}/approvals/{decision_id}
POST  /aura/v1/investigations/{id}/cancel
POST  /aura/v1/investigations/{id}/steer
POST  /aura/v1/investigations/{id}/retry
POST  /aura/v1/investigations/{id}/evidence
POST  /aura/v1/investigations/{id}/hypotheses
PATCH /aura/v1/investigations/{id}/hypotheses/{hypothesis_id}
POST  /aura/v1/investigations/{id}/feedback
POST  /aura/v1/webhooks/investigations/{source}
```

Create and webhook intake honor `Idempotency-Key`, falling back to
`source + external alert id`. The key is SHA-256 hashed before becoming a
backend key.

`GET .../events` is store-backed SSE. Timeline sequence numbers are SSE IDs,
and `Last-Event-ID` replays missed entries before live delivery. Pub/sub is only
a wake mechanism; polling the durable timeline recovers dropped notifications.

## Lifecycle

```text
queued -> running -> completed
                  -> failed
                  -> cancelled
                  -> interrupted
                  -> awaiting_input -> queued
queued ----------------> cancelled
```

Terminal status cannot change. Feedback can update a terminal projection
without changing that status. Retry creates a linked investigation and a new
attempt instead of reopening the old record.

Running work owns a renewable, random-token lease. Every runner projection and
timeline write validates the owner, token, and backend clock atomically with the
compare-and-swap. Lease heartbeat lifetime is structurally tied to the runner,
including agent construction and initial provider startup. Another worker marks
an expired lease `interrupted`; it does not automatically retry because an MCP
call may have caused a side effect before the process failed. Operators
explicitly retry.

## Evidence and governance

Task findings and tool observations become structured evidence. Tool arguments
are never written to the investigation timeline. Raw task and tool output is not
retained by default; the ledger stores bounded policy summaries and a SHA-256
content hash. The opt-in `AURA_INVESTIGATION_PERSIST_TOOL_OUTPUT=true` stores a
bounded redacted excerpt for inline outputs. Scratchpad-confined outputs retain
their bounded pointer plus the raw payload hash rather than reopening the
transient file after cleanup. Investigation runs suppress orchestration artifact
persistence even when the selected agent config has a `memory_dir`, preventing
that independent debug surface from retaining unredacted tool traffic.

HITL approval lifecycle events are projected into governed action records. The
authenticated investigation-scoped approval resource reads the immutable parked
request, including exact tool arguments, without copying those arguments into
the investigation timeline. The generic `POST /v1/approvals/{decision_id}` route
also requires the investigation API key for investigation-owned decisions when
HMAC authentication is not configured, preventing an unprotected alias.

The runner accepts only the final report JSON contract and validates calibrated
confidence, inconclusive limitations, bounded actions, and report size before
completion. The deterministic report wrapper inventories the exact evidence and
hypotheses in the durable projection instead of asking a second model to
reconstruct an audit trail.

## Storage

The in-memory store supports unit tests and embedded single-process use. The web
server requires Redis/Valkey whenever investigations are enabled. Redis/Valkey
uses:

```text
{prefix}:investigation:{id}
{prefix}:investigation:{id}:events
{prefix}:investigations
{prefix}:investigations:queue
{prefix}:investigations:leases
{prefix}:investigations:retention
{prefix}:investigation:dedupe:{sha256}
```

Create and compare-and-swap updates are Lua-atomic. Projection, event sequence,
queue membership, lease fencing, and terminal-state protection move together.
Redis Lua execution excludes concurrent commands but is not a rollback
transaction. The scripts validate record/index key types and required metadata
before their first write to prevent deterministic command errors from leaving a
partial update. Infrastructure failures such as OOM or process loss can still
interrupt a script after a write, so the backend requirements below are part of
the durability contract.
Retention starts only after terminal completion, so active work and its
idempotency mapping do not expire. Configure retention with
`AURA_SESSION_STORE_INVESTIGATION_TTL_SECS`. The Helm chart requires Redis when
investigations are enabled.

## Startup invariants

The web server validates investigation policy before connecting to the session
store. Enabling investigations requires all of the following:

| Setting | Requirement |
| --- | --- |
| `AURA_SESSION_STORE` | `redis` |
| `AURA_SESSION_STORE_URL` | Reachable `redis://` or `rediss://` Redis/Valkey URL |
| `AURA_INVESTIGATION_API_KEY` | 32-512 bytes, valid as an HTTP header value, with no surrounding whitespace |
| `AURA_INVESTIGATION_ALLOWED_AGENTS` | Required with multiple configs unless `DEFAULT_AGENT` is set; otherwise defaults to the sole agent |
| `AURA_INVESTIGATION_REQUIRE_HITL` | Defaults to `true`; eligible agents with MCP servers need a nonempty `[hitl].require_approval` list |
| Investigation lease | 15-3600 seconds and no longer than the investigation timeout |
| Redis/Valkey eviction policy | `maxmemory-policy=noeviction` |
| Redis/Valkey persistence | Durable AOF and/or appropriately frequent RDB snapshots, with restore procedures tested |

Startup probes the representative unprivileged command set used in production,
including `TIME`, hashes, sorted sets, `TYPE`, `PEXPIREAT`, `ZRANGEBYSCORE`,
`ZREM`, `PERSIST`, `GETDEL`, and pub/sub. Aura deliberately does not require
`CONFIG GET`: managed Redis services commonly deny `CONFIG` to application
credentials. Deployment automation and monitoring must enforce the eviction
and persistence requirements instead.

The Helm chart rejects `--enable-investigations` in `server.args`; use
`investigations.enabled` so Redis/API-key validation and the `Recreate` rollout
strategy cannot be bypassed.

For local development with Redis/Valkey already running:

```bash
AURA_ENABLE_INVESTIGATIONS=true \
AURA_SESSION_STORE=redis \
AURA_SESSION_STORE_URL=redis://127.0.0.1:6379 \
AURA_INVESTIGATION_API_KEY=local-dev-investigation-key-change-me \
AURA_INVESTIGATION_ALLOWED_AGENTS=sre-investigator \
CONFIG_PATH=examples/complete/autonomous-incident-investigator.toml \
cargo run --bin aura-web-server
```

## Security

`AURA_INVESTIGATION_API_KEY` protects every investigation and webhook route via
`Authorization: Bearer` or `X-Aura-Api-Key`. The server rejects startup when
investigations are enabled without a valid credential. This is a trusted
control-plane credential, not a tenant identity: its holder can create, read,
steer, cancel, retry, and approve every investigation in the deployment. Use a
dedicated secret and do not distribute it to untrusted alert producers.

The server resolves `AURA_INVESTIGATION_ALLOWED_AGENTS` to canonical agent IDs
at startup. With no explicit list it permits only `DEFAULT_AGENT`, or the sole
loaded agent. The same policy is checked again immediately before execution so
queued work cannot bypass a deployment policy change. Agents with MCP servers
must configure HITL by default; autonomous webhook approval routes must use
HTTPS. `AURA_INVESTIGATION_REQUIRE_HITL=false` is the explicit override.

The Helm chart derives a release-specific Redis prefix unless one is supplied
and uses a `Recreate` deployment strategy while investigations are enabled, so
different policy versions do not execute concurrently during a chart-managed
rollout. External ConfigMap or Secret updates still require an explicit pod
rollout.

Request-derived MCP credentials are deliberately excluded from background
execution. Investigations use static deployment credentials so arbitrary HTTP
authorization headers never become durable job data.
