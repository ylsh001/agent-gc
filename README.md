# agent-gc

`agent-gc` is a standalone Rust service for the lifecycle of resources created during AI tasks.
It keeps temporary artifacts safe, produces auditable cleanup plans, and promotes approved tool
candidates into a local immutable tool catalogue. The service is intentionally independent from
Agent Center while its HTTP contracts stabilize.

## Scope

The first release handles task reports, logs, caches, files, Skill bundles, MCP bundles, CLI
bundles, and generic tool bundles. It stores metadata in SQLite and content in a local SHA-256
content-addressed store. Credentials, chat messages, and business snapshots are never persisted.

Cleanup uses a plan/apply flow. Objects with active references, legal holds, or promoted state are
protected. Promotion always creates an approval record. Approval publishes a local `agent-gc://`
tool reference. A future adapter will publish the same immutable version through the Agent Center
`tools` module without changing the lifecycle records.

Workspace capture is explicit and bounded. Register a task workspace, scan it recursively, or
submit a precise path observation from a runner when a child process creates a file. External
directories can be registered as additional workspaces after they pass the allowed-root check.
The model reviewer receives metadata only and returns an advisory recommendation. Program rules
still decide retention and deletion.

## Run

```powershell
$env:AGENT_GC_WORKSPACE = "$PWD/data/agent-gc"
$env:AGENT_GC_BIND = "127.0.0.1:18086"
cargo run
```

Configuration:

| Variable | Default | Purpose |
| --- | --- | --- |
| `AGENT_GC_BIND` | `127.0.0.1:18086` | Listen address |
| `AGENT_GC_WORKSPACE` | `./data/agent-gc` | Database and blob store root |
| `AGENT_GC_DATABASE_URL` | SQLite file in workspace | Override database URL |
| `AGENT_GC_MAX_OBJECT_BYTES` | `134217728` | Maximum inline object size |
| `AGENT_GC_ALLOWED_ROOTS` | empty | Semicolon-separated roots allowed for workspace capture |
| `AGENT_GC_WATCH_INTERVAL_MS` | `10000` | Periodic workspace scan interval, set to `0` to disable |
| `AGENT_GC_MODEL_BASE_URL` | empty | OpenAI-compatible model base URL |
| `AGENT_GC_MODEL_API_KEY` | empty | Model API key, supplied only through the process environment |
| `AGENT_GC_MODEL_NAME` | `gpt-6.3-astra` | Model used by the advisory reviewer |
| `AGENT_GC_MODEL_TIMEOUT_MS` | `60000` | Model request timeout |
| `RUST_LOG` | `agent_gc=info,tower_http=info` | Log filter |

## Endpoints

```text
GET  /__health
POST /objects
GET  /objects
GET  /objects/{id}
POST /objects/{id}/seal
POST /objects/{id}/ai-review
GET  /objects/{id}/content
POST /objects/{id}/refs
DELETE /objects/{id}/refs/{ref_id}
POST /objects/{id}/promotions
GET  /promotions/{id}
POST /promotions/{id}/approve
POST /promotions/{id}/reject
POST /promotions/{id}/rollback
POST /workspaces
GET  /workspaces/{id}
POST /workspaces/{id}/scan
POST /workspaces/{id}/capture
POST /sweeps
GET  /sweeps/{id}
POST /path-sweeps
GET  /path-sweeps/{id}
GET  /events
```

All write operations are designed for `Idempotency-Key` and revision checks. The current standalone
service uses `X-Agent-Gc-Actor` for local development. Center integration will replace that header
with the existing principal forwarding contract.

## Development

```powershell
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
```

## Regression and stress tests

With a running service, the regression script checks health, content round trips, expiry cleanup,
reference and pending-promotion protection, promotion idempotency and rollback, workspace capture,
and the event stream. Pass `-WorkspaceRoot` to enable the workspace checks. Pass `-ModelReview` only
when the model environment variables are configured.

```powershell
pwsh -File scripts/regression.ps1 -BaseUrl http://127.0.0.1:18086
pwsh -File scripts/regression.ps1 -BaseUrl http://127.0.0.1:18086 -WorkspaceRoot $PWD
```

The stress script uses PowerShell 7 parallel workers to register and seal objects, reports worker
latency and throughput, then plans and applies cleanup. It exits nonzero on request failures or if
successful objects are left undeleted.

```powershell
pwsh -File scripts/stress.ps1 -BaseUrl http://127.0.0.1:18086 -Concurrency 8 -RequestsPerWorker 50
```

`path-sweeps` is the controlled filesystem cleanup flow. It stores a plan of old files or
directories, checks the root and current modification time again during apply, and records skipped
entries. The DSH helper targets only old two-level session directories under `.dsh\sessions`.
It never removes the DSH home or a project workspace by itself.

```powershell
pwsh -File scripts/dsh-cleanup.ps1 -BaseUrl http://127.0.0.1:18086 -Mode Plan -OlderThanDays 30
pwsh -File scripts/dsh-cleanup.ps1 -BaseUrl http://127.0.0.1:18086 -Mode Apply -PlanId <plan-id>
pwsh -File scripts/dsh-cleanup.ps1 -BaseUrl http://127.0.0.1:18086 -Target StorageSessions -Mode Plan -OlderThanDays 30
pwsh -File scripts/dsh-cleanup.ps1 -BaseUrl http://127.0.0.1:18086 -Target Sessions -Depth 1 -EmptyOnly -Mode Plan
```

The local tool catalogue is deliberately small. It provides a stable target for lifecycle tests,
while publication into the Center `tools` module remains a separate versioned adapter.

