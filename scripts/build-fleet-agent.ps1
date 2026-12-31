param(
    [string]$Version = "0.1.0",
    [switch]$SkipSigning
)
$ErrorActionPreference = "Stop"
if ($Version -notmatch '^\d+\.\d+\.\d+([\-+][A-Za-z0-9.-]+)?$') { throw "Version must use semantic version format, e.g. 1.2.3." }
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root
$Python = Join-Path $Root ".venv\Scripts\python.exe"
if (-not (Test-Path $Python)) { throw "Project virtualenv missing: $Python" }
& $Python -m PyInstaller --noconfirm --clean --onefile --noconsole --name RobistNodeAgent --paths $Root --hidden-import win32timezone --hidden-import servicemanager --hidden-import win32service --hidden-import win32serviceutil --hidden-import win32event --collect-submodules node_agent --exclude-module node_agent._appcontainer_probe node_agent\service.py
if ($LASTEXITCODE -ne 0) { throw "RobistNodeAgent build failed." }
$AgentExe = Join-Path $Root "dist\RobistNodeAgent.exe"
if (-not (Test-Path $AgentExe)) { throw "Agent executable was not produced." }
& $Python -m PyInstaller --noconfirm --clean --onefile --noconsole --name RobistNodeSetup --paths $Root --hidden-import tkinter --hidden-import tkinter.filedialog --hidden-import tkinter.simpledialog --hidden-import tkinter.messagebox --add-binary "$AgentExe;." --add-data "$Root\node_agent\apply_update.ps1;." --add-data "$Root\node_agent\remote_uninstall.ps1;." node_agent\installer.py
if ($LASTEXITCODE -ne 0) { throw "RobistNodeSetup build failed." }
$SetupExe = Join-Path $Root "dist\RobistNodeSetup.exe"
$Authenticode = "unsigned-development-build"
if (-not $SkipSigning -and $env:ROBIST_SIGNING_CERT_THUMBPRINT) {
    & (Join-Path $Root "scripts\sign-fleet-binaries.ps1") -Paths @($AgentExe, $SetupExe)
    if ($LASTEXITCODE -ne 0) { throw "Authenticode signing failed." }
    $Authenticode = "signed-and-verified"
} else {
    Write-Warning "No organization-issued Authenticode certificate configured. Artifacts are unsigned development builds, not production installers."
}
$UpdateStage = Join-Path $Root "dist\agent-update-stage"
New-Item -ItemType Directory -Force -Path $UpdateStage | Out-Null
Copy-Item -LiteralPath $AgentExe -Destination (Join-Path $UpdateStage "RobistNodeAgent.exe") -Force
$UpdatePackage = Join-Path $Root ("dist\RobistNodeAgent-" + $Version + "-update.zip")
if (Test-Path $UpdatePackage) { Remove-Item -LiteralPath $UpdatePackage -Force }
Compress-Archive -LiteralPath (Join-Path $UpdateStage "RobistNodeAgent.exe") -DestinationPath $UpdatePackage -CompressionLevel Optimal
$UpdatePackageHash = (Get-FileHash $UpdatePackage -Algorithm SHA256).Hash.ToLowerInvariant()
$UpdatePackageSize = (Get-Item -LiteralPath $UpdatePackage).Length
$BuildInfo = [ordered]@{
    version = $Version
    built_utc = (Get-Date).ToUniversalTime().ToString("o")
    agent_sha256 = (Get-FileHash $AgentExe -Algorithm SHA256).Hash
    installer_sha256 = (Get-FileHash $SetupExe -Algorithm SHA256).Hash
    update_package = [IO.Path]::GetFileName($UpdatePackage)
    update_package_sha256 = $UpdatePackageHash
    update_package_size_bytes = $UpdatePackageSize
    authenticode = $Authenticode
}
$BuildInfo | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $Root "dist\build-info.json") -Encoding UTF8
Write-Host "Built: $AgentExe"
Write-Host "Built: $SetupExe"
