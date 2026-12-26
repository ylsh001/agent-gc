# agent-gc design

## Purpose

`agent-gc` owns the lifecycle of resources produced while an AI task runs. It separates
short-lived task objects from reusable tools and records every cleanup or promotion decision.

The first standalone release stores objects locally. It does not read Agent Center tables and
does not execute arbitrary generated commands.

The product migration to a distributable Rust CLI binary is documented in
[cli-binary-plan.md](cli-binary-plan.md). The current HTTP surface remains a compatibility adapter
until the CLI and JSONL protocol are published.

## Object lifecycle

    registered -> quarantined -> retained
    retained -> purging -> deleted
    retained -> approval_required -> promoted -> revoked

Registration creates metadata and an optional content-addressed blob. Sealing verifies the blob
and makes the object eligible for retention or promotion. Promotion requires a separate approval
request. Cleanup requires a generated plan and a later apply call.

## Storage

- SQLite metadata lives in `AGENT_GC_WORKSPACE/agent-gc.db`.
- Content is stored under `blob-store/objects/sha256/<prefix>/<prefix>/<digest>`.
- Uploads use a staging file and an atomic rename.
- External objects may store a reference without copying content.
- The database contains hashes, references, scopes, and lifecycle metadata. It does not contain
  credentials, chat messages, or business snapshots.

## Cleanup safety

A sweep only includes expired objects in `retained` or `eligible` state. Active references, legal
holds, promoted objects, and objects whose expiry moved into the future are skipped. Each applied
object moves to `purging` before its blob is removed. A retry of the same sweep can finish a
`purging` object after a process interruption.

The first policy defaults are 24 hours for caches, 7 days for failed objects, 30 days for
completed reports, and 14 days for tool candidates.

## Promotion safety

Only `tool_bundle`, `skill`, `mcp`, and `cli` objects can be promoted. The request records the
source object revision, desired scope, version, and idempotency key. Approval stores a separate
approver identity and produces an immutable local `agent-gc://tools/...` reference.

Center integration will replace the local actor header with the principal forwarding contract and
will publish the immutable version through a versioned `tools` module API. The local promotion
record remains the source of lifecycle history.

## Integration boundary

The intended future contract has three parts.

1. Center supplies task, delegation, owner, and project context.
2. `agent-gc` owns object retention, cleanup plans, promotion state, and audit events.
3. The `tools` module accepts a validated immutable bundle and returns a registry reference.

No integration code is included in this standalone repository yet.

## Workspace capture

The service does not infer files from model text. A runner registers one or more task workspaces,
then calls the recursive scan endpoint or reports an exact path observation when a child process
creates or modifies a file. A registered external directory uses the same flow, so files outside
the primary workspace can still be captured without allowing arbitrary filesystem traversal.

Repeated scans are deduplicated by workspace, source path, and content hash. A changed file creates
a new object while the previous object remains subject to its own retention policy. Symlinks and
known dependency directories are skipped by the scanner.

The service also runs a bounded periodic scan for every active workspace. This catches files made
by nested child processes after the task runner registered the workspace. A runner can still call
the precise capture endpoint for short-lived files that may disappear before the next scan.

## Filesystem sweeps

Workspace capture stores a copy in the content-addressed store. It does not remove source files.
For controlled cleanup of generated directories, `POST /path-sweeps` creates a persisted plan with a
canonical root, exact entry depth, entry type, modification cutoff, size, and plan digest. Apply
rechecks the root, symlink boundary, entry type, and newest modification time before removing each
candidate. Changed or missing entries are skipped and counted. An `empty_only` plan can select only
directories with no children, and apply rechecks that condition again. If a model is configured,
the plan defaults to model gating. Each candidate must receive a low-risk `delete` decision with
confidence at least 0.98 or it is skipped. Model-gated plans are limited to 200 candidates per
request. A caller can explicitly set `model_gate=false` for a controlled rule-only maintenance
window. The DSH helper uses this contract for old `.dsh/sessions` entries, while project
workspaces remain outside its default target.

## Model actions

When model environment variables are configured, `POST /ai-actions/plan` sends bounded object
metadata and server-computed safety facts to an OpenAI-compatible `/v1/chat/completions` endpoint.
The response is parsed into an allowlisted action structure and stored in `gc_ai_actions` as a
`proposed` record. `POST /ai-actions/{id}/apply` or `POST /ai-actions/run` then re-reads the
object and applies the action only when the stored revision and server policy still match.

The model can propose `delete`, `archive`, `organize`, `promote`, `retain`, or `review`. Archive
keeps the content in the content-addressed store and requires confidence of at least 0.80 with
non-high risk. Organize changes only a validated display name and retention class under the same
quality gate. Delete requires an expired object, no references, no legal hold, no pending
promotion, low risk, and confidence of at least 0.98. Promotion requires a tool object with stored
content, low risk, and confidence of at least 0.95. It creates the existing promotion record and
keeps human approval by default. `AGENT_GC_AI_AUTO_PROMOTE=true` enables automatic approval only
for that narrow low-risk case.

The old `POST /objects/{id}/ai-review` endpoint remains compatible and advisory. The model never
gets file contents, arbitrary paths, credentials, or direct filesystem permissions. Every proposed,
applied, skipped, and failed action is recorded in `gc_events`, and an object revision change
causes a conflict instead of an unchecked write.

