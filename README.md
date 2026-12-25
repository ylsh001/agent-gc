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
| `RUST_LOG` | `agent_gc=info,tower_http=info` | Log filter |

## Endpoints

```text
GET  /__health
POST /objects
GET  /objects
GET  /objects/{id}
POST /objects/{id}/seal
GET  /objects/{id}/content
POST /objects/{id}/refs
DELETE /objects/{id}/refs/{ref_id}
POST /objects/{id}/promotions
GET  /promotions/{id}
POST /promotions/{id}/approve
POST /promotions/{id}/reject
POST /promotions/{id}/rollback
POST /sweeps
GET  /sweeps/{id}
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

The local tool catalogue is deliberately small. It provides a stable target for lifecycle tests,
while publication into the Center `tools` module remains a separate versioned adapter.

