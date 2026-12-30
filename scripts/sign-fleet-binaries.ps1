param(
    [Parameter(Mandatory=$true)][string[]]$Paths
)
$ErrorActionPreference = "Stop"
$Thumbprint = ($env:ROBIST_SIGNING_CERT_THUMBPRINT -replace '\s','').ToUpperInvariant()
if (-not $Thumbprint) { throw "Set ROBIST_SIGNING_CERT_THUMBPRINT to an organization-issued code-signing certificate thumbprint." }
$Cert = Get-ChildItem "Cert:\CurrentUser\My\$Thumbprint" -ErrorAction SilentlyContinue
if (-not $Cert) { $Cert = Get-ChildItem "Cert:\LocalMachine\My\$Thumbprint" -ErrorAction SilentlyContinue }
if (-not $Cert -or -not $Cert.HasPrivateKey) { throw "The selected code-signing certificate/private key is unavailable." }
if ($Cert.EnhancedKeyUsageList -and -not ($Cert.EnhancedKeyUsageList | Where-Object { $_.ObjectId.Value -eq "1.3.6.1.5.5.7.3.3" })) {
    throw "Certificate is not valid for code signing."
}
$SignTool = (Get-Command signtool.exe -ErrorAction Stop).Source
foreach ($Path in $Paths) {
    if (-not (Test-Path -LiteralPath $Path)) { throw "Missing signing target: $Path" }
    & $SignTool sign /fd SHA256 /td SHA256 /tr "http://timestamp.digicert.com" /sha1 $Thumbprint $Path
    if ($LASTEXITCODE -ne 0) { throw "Authenticode signing failed: $Path" }
    & $SignTool verify /pa /all $Path
    if ($LASTEXITCODE -ne 0) { throw "Authenticode verification failed: $Path" }
}
