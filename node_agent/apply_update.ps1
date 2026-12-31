param(
    [Parameter(Mandatory=$true)][int]$ParentPid,
    [Parameter(Mandatory=$true)][string]$InstallRoot,
    [Parameter(Mandatory=$true)][string]$StagedExe,
    [Parameter(Mandatory=$true)][string]$StateRoot,
    [Parameter(Mandatory=$true)][string]$Version,
    [Parameter(Mandatory=$true)][string]$ReleaseId
)
$ErrorActionPreference = 'Stop'
$serviceName = 'RobistNodeAgent'
$target = Join-Path $InstallRoot 'RobistNodeAgent.exe'
$installStaged = Join-Path $InstallRoot 'RobistNodeAgent.exe.new'
$backup = Join-Path $InstallRoot 'RobistNodeAgent.exe.rollback'
$versionFile = Join-Path $StateRoot 'agent-version.txt'
$versionBackup = Join-Path $StateRoot 'agent-version.rollback'
$healthFile = Join-Path $StateRoot 'agent-health.json'
$installedNew = $false
try {
    try { Wait-Process -Id $ParentPid -Timeout 60 -ErrorAction SilentlyContinue } catch {}
    if (-not (Test-Path -LiteralPath $StagedExe -PathType Leaf)) { throw 'Staged executable is missing.' }
    if ((Get-Item -LiteralPath $StagedExe).Length -lt 1MB) { throw 'Staged executable is too small.' }
    Copy-Item -LiteralPath $StagedExe -Destination $installStaged -Force
    if ((Get-Item -LiteralPath $installStaged).Length -ne (Get-Item -LiteralPath $StagedExe).Length) { throw 'Same-volume staging copy verification failed.' }
    if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) {
        Stop-Service -Name $serviceName -Force -ErrorAction SilentlyContinue
        $deadline = (Get-Date).AddSeconds(45)
        while ((Get-Service -Name $serviceName).Status -ne 'Stopped' -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 500 }
        if ((Get-Service -Name $serviceName).Status -ne 'Stopped') { throw 'Agent service did not stop.' }
    }
    if (Test-Path -LiteralPath $backup) { Remove-Item -LiteralPath $backup -Force }
    if (Test-Path -LiteralPath $target) { Move-Item -LiteralPath $target -Destination $backup }
    if (Test-Path -LiteralPath $versionFile) { Copy-Item -LiteralPath $versionFile -Destination $versionBackup -Force }
    Remove-Item -LiteralPath $healthFile -Force -ErrorAction SilentlyContinue
    Move-Item -LiteralPath $installStaged -Destination $target
    Set-Content -LiteralPath $versionFile -Value $Version -Encoding ascii
    $installedNew = $true
    Start-Service -Name $serviceName
    $deadline = (Get-Date).AddSeconds(90)
    $healthy = $false
    while ((Get-Date) -lt $deadline) {
        if (Test-Path -LiteralPath $healthFile) {
            try {
                $health = Get-Content -LiteralPath $healthFile -Raw | ConvertFrom-Json
                if ($health.version -eq $Version -and [int64]$health.timestamp -ge ([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - 30)) { $healthy = $true; break }
            } catch {}
        }
        Start-Sleep -Seconds 2
    }
    if (-not $healthy) { throw 'Updated agent failed its authenticated heartbeat health check.' }
    Remove-Item -LiteralPath $backup -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $versionBackup -Force -ErrorAction SilentlyContinue
    exit 0
} catch {
    try {
        Remove-Item -LiteralPath $installStaged -Force -ErrorAction SilentlyContinue
        if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) { Stop-Service -Name $serviceName -Force -ErrorAction SilentlyContinue }
        if ($installedNew -and (Test-Path -LiteralPath $target)) { Remove-Item -LiteralPath $target -Force }
        if (Test-Path -LiteralPath $backup) { Move-Item -LiteralPath $backup -Destination $target -Force }
        if (Test-Path -LiteralPath $versionBackup) { Move-Item -LiteralPath $versionBackup -Destination $versionFile -Force }
        elseif (Test-Path -LiteralPath $versionFile) { Remove-Item -LiteralPath $versionFile -Force }
        if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) {
            Start-Service -Name $serviceName
            $rollbackVersion = '0.0.0'
            if (Test-Path -LiteralPath $versionFile) { $rollbackVersion = (Get-Content -LiteralPath $versionFile -Raw).Trim() }
            $rollbackDeadline = (Get-Date).AddSeconds(90)
            $rollbackHealthy = $false
            while ((Get-Date) -lt $rollbackDeadline) {
                if (Test-Path -LiteralPath $healthFile) {
                    try {
                        $health = Get-Content -LiteralPath $healthFile -Raw | ConvertFrom-Json
                        if ($health.version -eq $rollbackVersion -and [int64]$health.timestamp -ge ([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - 30)) { $rollbackHealthy = $true; break }
                    } catch {}
                }
                Start-Sleep -Seconds 2
            }
            $result = @{ status = $(if ($rollbackHealthy) { 'rolled_back' } else { 'rollback_failed' }); release_id = $ReleaseId; attempted_version = $Version; restored_version = $rollbackVersion; timestamp = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() }
            $result | ConvertTo-Json -Compress | Set-Content -LiteralPath (Join-Path $StateRoot 'update-result.json') -Encoding UTF8
        }
    } catch {}
    exit 1
}
