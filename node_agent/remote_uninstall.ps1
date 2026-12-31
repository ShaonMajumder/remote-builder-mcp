param(
    [Parameter(Mandatory=$true)][int]$AgentPid,
    [Parameter(Mandatory=$true)][string]$RequestId
)
$ErrorActionPreference = "Continue"
$ServiceName = "RobistNodeAgent"
$ProgramRoot = Join-Path $env:ProgramFiles "Robist\NodeAgent"
$MachineState = Join-Path $env:ProgramData "Robist\NodeAgent"

# Disable SCM recovery before stopping the worker so it cannot restart while cleanup runs.
& sc.exe failure $ServiceName reset= 0 actions= "" | Out-Null
& sc.exe failureflag $ServiceName 0 | Out-Null
& sc.exe stop $ServiceName | Out-Null
try { Wait-Process -Id $AgentPid -Timeout 120 -ErrorAction SilentlyContinue } catch {}
$deadline = (Get-Date).AddSeconds(30)
while ((Get-Process -Id $AgentPid -ErrorAction SilentlyContinue) -and (Get-Date) -lt $deadline) {
    Start-Sleep -Milliseconds 500
}
& sc.exe delete $ServiceName | Out-Null

# The coordinator has already revoked this identity. Remove app credential files after exit.
if (-not (Get-Process -Id $AgentPid -ErrorAction SilentlyContinue)) {
    Remove-Item -LiteralPath $ProgramRoot -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $MachineState -Recurse -Force -ErrorAction SilentlyContinue
    $usersRoot = Join-Path $env:SystemDrive "Users"
    if (Test-Path $usersRoot) {
        Get-ChildItem -LiteralPath $usersRoot -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object {
            $userState = Join-Path $_.FullName "AppData\Local\Robist\NodeAgent"
            Remove-Item -LiteralPath $userState -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    $logRoot = Join-Path $env:ProgramData "Robist"
    $result = [ordered]@{ request_id=$RequestId; status="uninstalled"; completed_at=[DateTime]::UtcNow.ToString("o") }
    try { $result | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $logRoot "remote-uninstall-$RequestId.json") -Encoding UTF8 } catch {}
}

# Delete this staged helper after this PowerShell process exits.
$scriptPath = $PSCommandPath
$scriptDirectory = Split-Path -Parent $scriptPath
$deleteCommand = 'timeout /t 3 /nobreak >nul & del /f /q "' + $scriptPath + '" & rmdir /q "' + $scriptDirectory + '"'
Start-Process -FilePath "cmd.exe" -ArgumentList @("/c", $deleteCommand) -WindowStyle Hidden
