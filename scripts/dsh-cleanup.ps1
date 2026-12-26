[CmdletBinding()]
param(
    [string]$BaseUrl = "http://127.0.0.1:18086",
    [string]$DshHome = (Join-Path $env:USERPROFILE ".dsh"),
    [ValidateSet("Plan", "Apply")]
    [string]$Mode = "Plan",
    [string]$PlanId = "",
    [int]$OlderThanDays = 30,
    [ValidateSet("Sessions", "StorageSessions")]
    [string]$Target = "Sessions",
    [int]$Depth = 0,
    [switch]$EmptyOnly,
    [switch]$RuleOnly,
    [string]$Actor = "dsh-cleanup"
)

$ErrorActionPreference = "Stop"
if ($OlderThanDays -lt 1 -or $OlderThanDays -gt 3650) {
    throw "OlderThanDays must be between 1 and 3650"
}

function Invoke-GcApi {
    param(
        [string]$Method,
        [string]$Path,
        [object]$Body = $null
    )
    $params = @{
        Method = $Method
        Uri = "$BaseUrl$Path"
        Headers = @{ "X-Agent-Gc-Actor" = $Actor }
        UseBasicParsing = $true
        SkipHttpErrorCheck = $true
    }
    if ($null -ne $Body) {
        $params.ContentType = "application/json"
        $params.Body = ($Body | ConvertTo-Json -Compress -Depth 10)
    }
    $response = Invoke-WebRequest @params
    $json = if ($response.Content) { $response.Content | ConvertFrom-Json } else { $null }
    if ([int]$response.StatusCode -lt 200 -or [int]$response.StatusCode -ge 300) {
        throw "agent-gc returned $($response.StatusCode): $($response.Content)"
    }
    $json
}

$targetRoot = if ($Target -eq "Sessions") {
    Join-Path $DshHome "sessions"
} else {
    Join-Path $DshHome "storages\session_projcache\sessions"
}
$entryType = if ($Target -eq "Sessions") { "directory" } else { "file" }
$depth = if ($Depth -gt 0) { $Depth } elseif ($Target -eq "Sessions") { 2 } else { 1 }
if ($depth -gt 32) {
    throw "Depth must be between 1 and 32"
}
if (-not (Test-Path -LiteralPath $targetRoot -PathType Container)) {
    throw "DSH cleanup directory not found: $targetRoot"
}

if ($Mode -eq "Plan") {
    $request = @{
        mode = "plan"
        root_path = (Resolve-Path -LiteralPath $targetRoot).Path
        policy_version = "gc.dsh.$($Target.ToLowerInvariant()).v1"
        older_than_seconds = $OlderThanDays * 24 * 60 * 60
        entry_type = $entryType
        depth = $depth
        empty_only = [bool]$EmptyOnly
        max_entries = 10000
    }
    if ($RuleOnly) { $request.model_gate = $false }
    $plan = Invoke-GcApi POST "/path-sweeps" $request
    Write-Host "plan_id=$($plan.data.id)"
    Write-Host "target=$Target"
    Write-Host "root=$($plan.data.root_path)"
    Write-Host "cutoff_at=$($plan.data.cutoff_at)"
    Write-Host "candidate_count=$($plan.data.candidate_count) candidate_bytes=$($plan.data.candidate_bytes)"
    foreach ($candidate in @($plan.candidates)) {
        Write-Host "$($candidate.kind) $($candidate.modified_at) $($candidate.size) $($candidate.path)"
    }
    Write-Host "model_gate=$($plan.data.model_gate)"
    Write-Host "Run again with -Mode Apply -PlanId $($plan.data.id) to let agent-gc recheck and delete this plan."
    exit 0
}

if ([string]::IsNullOrWhiteSpace($PlanId)) {
    throw "PlanId is required when Mode is Apply"
}
$result = Invoke-GcApi POST "/path-sweeps" @{ mode = "apply"; plan_id = $PlanId }
Write-Host "applied_plan=$($result.data.id) deleted_count=$($result.data.deleted_count) skipped_count=$($result.data.skipped_count)"
