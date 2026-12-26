[CmdletBinding()]
param(
    [string]$BaseUrl = "http://127.0.0.1:18086",
    [int]$Concurrency = 8,
    [int]$RequestsPerWorker = 50,
    [int]$PayloadBytes = 512
)

$ErrorActionPreference = "Stop"
if ($Concurrency -lt 1 -or $Concurrency -gt 64) { throw "Concurrency must be between 1 and 64" }
if ($RequestsPerWorker -lt 1 -or $RequestsPerWorker -gt 10000) { throw "RequestsPerWorker must be between 1 and 10000" }

$health = Invoke-WebRequest -Uri "$BaseUrl/__health" -Headers @{ "X-Agent-Gc-Actor" = "stress-health" } -UseBasicParsing -SkipHttpErrorCheck
if ([int]$health.StatusCode -ne 200) { throw "stress health check failed with status $($health.StatusCode)" }

$started = [DateTimeOffset]::UtcNow
$workerResults = 1..$Concurrency | ForEach-Object -Parallel {
    $worker = $_
    $base = $using:BaseUrl
    $perWorker = $using:RequestsPerWorker
    $bytes = $using:PayloadBytes
    $actor = "stress-$worker"
    $ok = 0
    $failed = 0
    $latencies = [Collections.Generic.List[double]]::new()
    function Send-Request {
        param([string]$Method, [string]$Path, [string]$Body)
        $params = @{
            Method = $Method
            Uri = "$base$Path"
            Headers = @{ "X-Agent-Gc-Actor" = $actor }
            ContentType = "application/json"
            Body = $Body
            UseBasicParsing = $true
            SkipHttpErrorCheck = $true
        }
        Invoke-WebRequest @params
    }
    for ($i = 1; $i -le $perWorker; $i++) {
        $name = "stress-$worker-$i"
        $content = ("x" * $bytes) + "-$worker-$i"
        $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($content))
        $payload = @{
            kind = "cache"
            name = $name
            content_base64 = $encoded
            expires_at = 0
        } | ConvertTo-Json -Compress
        $watch = [Diagnostics.Stopwatch]::StartNew()
        try {
            $created = Send-Request POST "/objects" $payload
            if ([int]$created.StatusCode -ne 201) { $failed++; continue }
            $id = ($created.Content | ConvertFrom-Json).data.id
            $sealed = Send-Request POST "/objects/$id/seal" "{}"
            $watch.Stop()
            $latencies.Add($watch.Elapsed.TotalMilliseconds)
            if ([int]$sealed.StatusCode -eq 200) { $ok++ } else { $failed++ }
        } catch {
            $watch.Stop()
            $latencies.Add($watch.Elapsed.TotalMilliseconds)
            $failed++
        }
    }
    $sorted = @($latencies | Sort-Object)
    $p50 = if ($sorted.Count) { $sorted[[Math]::Min($sorted.Count - 1, [Math]::Floor($sorted.Count * 0.50))] } else { 0 }
    $p95 = if ($sorted.Count) { $sorted[[Math]::Min($sorted.Count - 1, [Math]::Floor($sorted.Count * 0.95))] } else { 0 }
    [PSCustomObject]@{
        Worker = $worker
        Ok = $ok
        Failed = $failed
        Requests = $ok + $failed
        P50Ms = [Math]::Round($p50, 2)
        P95Ms = [Math]::Round($p95, 2)
    }
} -ThrottleLimit $Concurrency

$finished = [DateTimeOffset]::UtcNow
$totalRequests = ($workerResults | Measure-Object -Property Requests -Sum).Sum
$totalOk = ($workerResults | Measure-Object -Property Ok -Sum).Sum
$totalFailed = ($workerResults | Measure-Object -Property Failed -Sum).Sum
$elapsedSeconds = ($finished - $started).TotalSeconds
$throughput = if ($elapsedSeconds -gt 0) { [Math]::Round($totalRequests / $elapsedSeconds, 2) } else { 0 }
$p95Workers = @($workerResults | Sort-Object P95Ms)
$overallP95 = if ($p95Workers.Count) { $p95Workers[[Math]::Min($p95Workers.Count - 1, [Math]::Floor($p95Workers.Count * 0.95))].P95Ms } else { 0 }

Write-Host "STRESS RESULT"
$workerResults | Format-Table -AutoSize
Write-Host "requests=$totalRequests ok=$totalOk failed=$totalFailed elapsed_seconds=$([Math]::Round($elapsedSeconds, 2)) throughput_req_s=$throughput worker_p95_ms=$overallP95"

$planBody = @{ mode = "plan"; policy_version = "gc.stress" } | ConvertTo-Json -Compress
$sweepHeaders = @{ "X-Agent-Gc-Actor" = "stress-cleanup" }
$planResponse = Invoke-WebRequest -Method Post -Uri "$BaseUrl/sweeps" -Headers $sweepHeaders -ContentType "application/json" -Body $planBody -UseBasicParsing -SkipHttpErrorCheck
$plan = $planResponse.Content | ConvertFrom-Json
if ([int]$planResponse.StatusCode -ne 201) { throw "stress cleanup plan failed with status $($planResponse.StatusCode)" }
$applyBody = @{ mode = "apply"; plan_id = $plan.data.id } | ConvertTo-Json -Compress
$applyResponse = Invoke-WebRequest -Method Post -Uri "$BaseUrl/sweeps" -Headers $sweepHeaders -ContentType "application/json" -Body $applyBody -UseBasicParsing -SkipHttpErrorCheck
if ([int]$applyResponse.StatusCode -ne 200) { throw "stress cleanup apply failed with status $($applyResponse.StatusCode)" }
$cleanupDeleted = (($applyResponse.Content | ConvertFrom-Json).data.deleted_count)
Write-Host "cleanup_deleted=$cleanupDeleted"

if ($totalFailed -gt 0) { exit 2 }
if ($cleanupDeleted -lt $totalOk) { throw "stress cleanup deleted $cleanupDeleted of $totalOk successful objects" }
Write-Host "STRESS PASSED"

