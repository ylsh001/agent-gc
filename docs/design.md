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

