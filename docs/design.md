# agent-gc design

## Purpose

`agent-gc` owns the lifecycle of resources produced while an AI task runs. It separates
short-lived task objects from reusable tools and records every cleanup or promotion decision.

The first standalone release stores objects locally. It does not read Agent Center tables and
does not execute arbitrary generated commands.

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
directories with no children, and apply rechecks that condition again. The DSH helper uses this
contract for old `.dsh/sessions` entries, while project workspaces remain outside its default target.

## Model review

When model environment variables are configured, `POST /objects/{id}/ai-review` sends only object
metadata to an OpenAI-compatible `/v1/chat/completions` endpoint. The response is parsed into a
small allowlisted structure and stored in `gc_ai_reviews`. It is advisory only. The model cannot
delete, retain, approve, or promote an object, and the API key is never persisted.

