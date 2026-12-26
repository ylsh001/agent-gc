[CmdletBinding()]
param(
    [string]$BaseUrl = "http://127.0.0.1:18086",
    [string]$WorkspaceRoot = "",
    [switch]$ModelReview,
    [switch]$ModelActions
)

$ErrorActionPreference = "Stop"
$actor = "regression-$([Guid]::NewGuid().ToString("N").Substring(0, 8))"

function Invoke-Api {
    param(
        [string]$Method,
        [string]$Path,
        [object]$Body = $null,
        [hashtable]$ExtraHeaders = @{}
    )
    $headers = @{ "X-Agent-Gc-Actor" = $actor }
    foreach ($key in $ExtraHeaders.Keys) { $headers[$key] = $ExtraHeaders[$key] }
    $params = @{
        Method = $Method
        Uri = "$BaseUrl$Path"
        Headers = $headers
        UseBasicParsing = $true
        SkipHttpErrorCheck = $true
    }
    if ($null -ne $Body) {
        $params.ContentType = "application/json"
        $params.Body = ($Body | ConvertTo-Json -Compress -Depth 12)
    }
    $response = Invoke-WebRequest @params
    $json = $null
    if ($response.Content) {
        try { $json = $response.Content | ConvertFrom-Json } catch {}
    }
    [PSCustomObject]@{
        Status = [int]$response.StatusCode
        Json = $json
        Raw = $response.Content
    }
}

function Assert-Check {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw "REGRESSION FAILED: $Message" }
}

function New-TestObject {
    param([string]$Kind, [string]$Name, [int]$ExpiresAt, [string]$Content = "regression-content")
    $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Content))
    $response = Invoke-Api POST "/objects" @{
        kind = $Kind
        name = $Name
        content_base64 = $encoded
        expires_at = $ExpiresAt
    }
    Assert-Check ($response.Status -eq 201) "register $Name returned $($response.Status)"
    $id = $response.Json.data.id
    $sealed = Invoke-Api POST "/objects/$id/seal"
    Assert-Check ($sealed.Status -eq 200) "seal $id returned $($sealed.Status)"
    return $id
}

$health = Invoke-Api GET "/__health"
Assert-Check ($health.Status -eq 200 -and $health.Json.ok) "health endpoint"
Write-Host "health ok"

$future = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() + 3600
$objectId = New-TestObject "file" "regression-file" $future "regression-file-content"
$content = Invoke-WebRequest -Uri "$BaseUrl/objects/$objectId/content" -UseBasicParsing
Assert-Check ([Text.Encoding]::UTF8.GetString($content.Content) -eq "regression-file-content") "content round trip"
Write-Host "content round trip ok"

$expiredId = New-TestObject "cache" "regression-expired" 0 "expired-content"
$plan = Invoke-Api POST "/sweeps" @{ mode = "plan"; policy_version = "gc.regression" }
Assert-Check ($plan.Status -eq 201 -and $plan.Json.data.candidate_count -ge 1) "expired object appeared in sweep plan"
$apply = Invoke-Api POST "/sweeps" @{ mode = "apply"; plan_id = $plan.Json.data.id }
Assert-Check ($apply.Status -eq 200 -and $apply.Json.data.deleted_count -ge 1) "expired object sweep apply"
$expiredState = Invoke-Api GET "/objects/$expiredId"
Assert-Check ($expiredState.Json.data.state -eq "deleted") "expired object was deleted"
Write-Host "expired cleanup ok"

$protectedId = New-TestObject "cache" "regression-protected" 0 "protected-content"
$ref = Invoke-Api POST "/objects/$protectedId/refs" @{ ref_type = "goal"; ref_id = "regression-goal" }
Assert-Check ($ref.Status -eq 204) "add protection reference"
$protectedPlan = Invoke-Api POST "/sweeps" @{ mode = "plan"; policy_version = "gc.regression" }
Assert-Check ($protectedPlan.Json.data.candidate_count -eq 0) "referenced object entered sweep plan"
Write-Host "reference protection ok"

$pendingId = New-TestObject "skill" "regression-pending" 0 "pending-content"
$promotion = Invoke-Api POST "/objects/$pendingId/promotions" @{
    scope = "project"
    project_id = "regression-project"
    name = "regression-pending"
    version = "0.1.0"
} @{ "Idempotency-Key" = "regression-promotion-1" }
Assert-Check ($promotion.Status -eq 202) "pending promotion request"
$replayedPromotion = Invoke-Api POST "/objects/$pendingId/promotions" @{
    scope = "project"
    project_id = "regression-project"
    name = "regression-pending"
    version = "0.1.0"
} @{ "Idempotency-Key" = "regression-promotion-1" }
Assert-Check ($replayedPromotion.Status -eq 200 -and $replayedPromotion.Json.replayed -eq $true -and $replayedPromotion.Json.data.id -eq $promotion.Json.data.id) "promotion idempotency replay"
$pendingPlan = Invoke-Api POST "/sweeps" @{ mode = "plan"; policy_version = "gc.regression" }
Assert-Check ($pendingPlan.Json.data.candidate_count -eq 0) "pending promotion was not protected"
$approval = Invoke-Api POST "/promotions/$($promotion.Json.data.id)/approve" @{ expected_revision = 1 }
Assert-Check ($approval.Status -eq 200 -and $approval.Json.data.state -eq "promoted") "promotion approval"
$rollback = Invoke-Api POST "/promotions/$($promotion.Json.data.id)/rollback"
Assert-Check ($rollback.Status -eq 200 -and $rollback.Json.data.state -eq "revoked") "promotion rollback"
Write-Host "promotion lifecycle ok"

if ($WorkspaceRoot) {
    $ownedRoot = Join-Path $WorkspaceRoot ("agent-gc-regression-" + [Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Force -Path (Join-Path $ownedRoot "nested\child") | Out-Null
    Set-Content -LiteralPath (Join-Path $ownedRoot "nested\child\first.txt") -Value "first"
    $workspace = Invoke-Api POST "/workspaces" @{
        root_path = $ownedRoot
        task_id = "regression-workspace"
    }
    Assert-Check ($workspace.Status -eq 201) "workspace registration"
    $workspaceId = $workspace.Json.data.id
    $scan = Invoke-Api POST "/workspaces/$workspaceId/scan" @{ max_files = 100; max_bytes = 1000000 }
    Assert-Check ($scan.Status -eq 200 -and $scan.Json.data.captured_objects -ge 1) "workspace recursive scan"
    Set-Content -LiteralPath (Join-Path $ownedRoot "nested\child\second.txt") -Value "second"
    $capture = Invoke-Api POST "/workspaces/$workspaceId/capture" @{
        path = (Join-Path $ownedRoot "nested\child\second.txt")
        operation = "create"
        process_id = "regression-child"
    }
    Assert-Check ($capture.Status -eq 200 -and $capture.Json.data.captured) "precise child path capture"
    Write-Host "workspace capture ok"
}

if ($ModelReview) {
    $reviewId = New-TestObject "skill" "regression-model-review" $future "model-review-content"
    $review = Invoke-Api POST "/objects/$reviewId/ai-review"
    Assert-Check ($review.Status -eq 200 -and $review.Json.data.advisory_only) "model review"
    Write-Host "model review ok: $($review.Json.data.review.action) confidence=$($review.Json.data.review.confidence)"
}

if ($ModelActions) {
    $actionObjectId = New-TestObject "file" "regression-model-action" $future "model-action-content"
    $actionPlan = Invoke-Api POST "/ai-actions/plan" @{ max_objects = 1; policy_version = "gc.regression.ai" }
    Assert-Check ($actionPlan.Status -eq 201 -and $actionPlan.Json.data.actions.Count -eq 1) "model action plan"
    $action = $actionPlan.Json.data.actions[0]
    $applied = Invoke-Api POST "/ai-actions/$($action.id)/apply" @{}
    Assert-Check ($applied.Status -eq 200 -and @("applied", "skipped") -contains $applied.Json.data.state) "model action apply"
    Write-Host "model action ok: action=$($action.action) state=$($applied.Json.data.state) object=$actionObjectId"
}

$events = Invoke-Api GET "/events?after=0&limit=500"
Assert-Check ($events.Status -eq 200 -and $events.Json.data.events.Count -gt 0) "event stream"
Write-Host "events ok: $($events.Json.data.events.Count)"
Write-Host "REGRESSION PASSED"

