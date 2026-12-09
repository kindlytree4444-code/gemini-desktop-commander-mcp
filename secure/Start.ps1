#Requires -Version 5.1
param([ValidateSet('probe','read','write','terminal')][string]$Mode='probe',[switch]$LocalOnly)
$ErrorActionPreference='Stop'
$base=Join-Path $env:ProgramFiles GdcSecure
$cfg=Get-Content -Raw -LiteralPath "$base\service.json" | ConvertFrom-Json
$id=[Security.Principal.WindowsIdentity]::GetCurrent()
if ($id.User.Value -ne $cfg.user -or ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {throw 'Use your original non-elevated account.'}
if ($Mode -ne 'probe' -and !(Test-Path -LiteralPath "$base\desktop\node_modules\@wonderwhy-er\desktop-commander\dist\index.js")) {throw 'Desktop runtime disabled. Complete the probe and dependency review first.'}
if ((Get-Service GdcSecureProxy).Status -ne 'Stopped') {throw 'Service already active.'}
if (Get-NetTCPConnection -State Listen -LocalPort 8020 -ErrorAction SilentlyContinue) {throw 'Port conflict'}
$ts="$env:ProgramFiles\Tailscale\tailscale.exe"
if(!$LocalOnly) {
    $status=& $ts status --json | ConvertFrom-Json
    if($LASTEXITCODE -or $status.BackendState -ne 'Running' -or $status.Self.DNSName.TrimEnd('.') -ne $cfg.host) {throw 'Check Tailscale identity.'}
    $routes=& $ts serve status --json | ConvertFrom-Json
    if($LASTEXITCODE -or !$routes -or @($routes.PSObject.Properties | ForEach-Object Name).Count -ne 0) {throw 'Existing Serve or Funnel configuration. Refusing to change routes.'}
    if (!($status.Self.CapMap.PSObject.Properties.Name -match '(^|/)funnel($|\?)')) {throw 'Funnel capability missing. Review the tailnet policy first.'}
    Write-Host "Public MCP URL https://$($cfg.host)/mcp ($Mode). Up to 60 minutes."
    # The bridge verifies the route again and requires OPEN interactively.
}
& "$env:SystemRoot\System32\sc.exe" start GdcSecureProxy | Out-Null
if($LASTEXITCODE){throw 'Service start failed'}
try {
    if($LocalOnly) {& "$base\SecureBridge.exe" bridge $Mode}
    else {& "$base\SecureBridge.exe" publish $Mode}
} finally {
    if((Get-Service GdcSecureProxy).Status -ne 'Stopped'){
        & "$env:SystemRoot\System32\sc.exe" stop GdcSecureProxy | Out-Null
    }
    if(!$LocalOnly){& $ts funnel status}
}