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

## Approve and revoke

    Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:18086/promotions/$($promotion.data.id)/approve" -ContentType "application/json" -Body '{"expected_revision":1}'
    Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:18086/promotions/$($promotion.data.id)/rollback"

## Plan and apply cleanup

    $plan = Invoke-RestMethod -Method Post -Uri http://127.0.0.1:18086/sweeps -ContentType "application/json" -Body '{"mode":"plan","policy_version":"gc.v1"}'
    Invoke-RestMethod -Method Post -Uri http://127.0.0.1:18086/sweeps -ContentType "application/json" -Body (@{mode="apply"; plan_id=$plan.data.id} | ConvertTo-Json)

