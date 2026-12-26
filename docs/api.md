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

## Approve and revoke

    Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:18086/promotions/$($promotion.data.id)/approve" -ContentType "application/json" -Body '{"expected_revision":1}'
    Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:18086/promotions/$($promotion.data.id)/rollback"

## Plan and apply cleanup

    $plan = Invoke-RestMethod -Method Post -Uri http://127.0.0.1:18086/sweeps -ContentType "application/json" -Body '{"mode":"plan","policy_version":"gc.v1"}'
    Invoke-RestMethod -Method Post -Uri http://127.0.0.1:18086/sweeps -ContentType "application/json" -Body (@{mode="apply"; plan_id=$plan.data.id} | ConvertTo-Json)

