# API examples

The service listens on `127.0.0.1:18086` by default.

## Register and seal an object

    $payload = @{
      kind = "skill"
      name = "repo-checker"
      content_base64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("hello"))
      retention = "candidate"
    } | ConvertTo-Json
    $created = Invoke-RestMethod -Method Post -Uri http://127.0.0.1:18086/objects -Headers @{"X-Agent-Gc-Actor" = "local-user"} -ContentType "application/json" -Body $payload
    $id = $created.data.id
    Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:18086/objects/$id/seal"

## Request promotion

    $payload = @{
      scope = "project"
      project_id = "project-demo"
      name = "repo-checker"
      version = "0.1.0"
    } | ConvertTo-Json
    $promotion = Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:18086/objects/$id/promotions" -Headers @{"Idempotency-Key" = "promote-demo-1"; "X-Agent-Gc-Actor" = "local-user"} -ContentType "application/json" -Body $payload

The returned promotion starts in `approval_required`.

## Capture a task workspace

Register the directory before the task runs. The root must be inside `AGENT_GC_ALLOWED_ROOTS` when
that setting is configured.

    $workspace = Invoke-RestMethod -Method Post -Uri http://127.0.0.1:18086/workspaces `
      -ContentType "application/json" `
      -Body (@{root_path="C:\\tasks\\demo"; task_id="task-demo"} | ConvertTo-Json)

    Invoke-RestMethod -Method Post `
      -Uri "http://127.0.0.1:18086/workspaces/$($workspace.data.id)/scan" `
      -ContentType "application/json" -Body '{"max_files":5000}'

When a child process reports a precise write, use the capture endpoint. This also handles a file
that was created outside the primary workspace after registering that directory as another
workspace.

    Invoke-RestMethod -Method Post `
      -Uri "http://127.0.0.1:18086/workspaces/$($workspace.data.id)/capture" `
      -ContentType "application/json" `
      -Body (@{path="C:\\tasks\\demo\\nested\\output.json"; operation="create"; process_id="worker-42"} | ConvertTo-Json)

## Ask for an advisory model review

Set `AGENT_GC_MODEL_BASE_URL`, `AGENT_GC_MODEL_API_KEY`, and `AGENT_GC_MODEL_NAME` before starting
the service. The request sends metadata only and does not change lifecycle state.

    Invoke-RestMethod -Method Post `
      -Uri "http://127.0.0.1:18086/objects/$id/ai-review"

## Plan and apply model actions

The action planner asks the configured model for one strict JSON action per bounded object. The
result is persisted as `proposed`; it does not change the object until it is applied.

    $plan = Invoke-RestMethod -Method Post `
      -Uri http://127.0.0.1:18086/ai-actions/plan `
      -ContentType "application/json" `
      -Body '{"max_objects":50,"policy_version":"gc.ai.v1"}'
    $actionId = $plan.data.actions[0].id
    Invoke-RestMethod -Method Post `
      -Uri "http://127.0.0.1:18086/ai-actions/$actionId/apply" `
      -ContentType "application/json" -Body '{}'

Pass `object_ids` when a caller needs an exact bounded set. This is useful for repeatable
evaluation and prevents unrelated historical objects from entering the plan.

    @{ object_ids = @($id); max_objects = 1; policy_version = "gc.ai.v1" } |
      ConvertTo-Json -Compress

For an unattended bounded run, use `auto_apply`. The server still applies the same revision,
reference, legal-hold, expiry, risk, and content checks for every action.

    Invoke-RestMethod -Method Post `
      -Uri http://127.0.0.1:18086/ai-actions/run `
      -ContentType "application/json" `
      -Body '{"max_objects":20,"auto_apply":true}'

The model cannot directly delete paths. A delete action applies only to an expired, unreferenced
object with no legal hold or pending promotion, low risk, confidence at least `0.98`, and an
unchanged object revision. Promotion creates the existing promotion record. Automatic promotion
approval additionally requires `AGENT_GC_AI_AUTO_PROMOTE=true`.

Archive and organize actions require confidence at least `0.80` and a non-high risk. Archive keeps
the content and organize changes only the validated object name and retention class.

Filesystem path sweeps have a separate `model_gate` option. When model credentials are configured,
it defaults to `true`, and a candidate is removed only after the model returns a low-risk delete
decision with confidence at least `0.98`. The server still rechecks the canonical root, entry type,
modification time, and `empty_only` condition. Set `model_gate=false` only for an intentional
rule-only sweep.

## Approve and revoke

    Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:18086/promotions/$($promotion.data.id)/approve" -ContentType "application/json" -Body '{"expected_revision":1}'
    Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:18086/promotions/$($promotion.data.id)/rollback"

## Plan and apply cleanup

    $plan = Invoke-RestMethod -Method Post -Uri http://127.0.0.1:18086/sweeps -ContentType "application/json" -Body '{"mode":"plan","policy_version":"gc.v1"}'
    Invoke-RestMethod -Method Post -Uri http://127.0.0.1:18086/sweeps -ContentType "application/json" -Body (@{mode="apply"; plan_id=$plan.data.id} | ConvertTo-Json)

