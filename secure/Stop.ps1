$ErrorActionPreference='Stop'
$svc=Get-Service GdcSecureProxy
if($svc.Status -ne 'Stopped') {
    & "$env:SystemRoot\System32\sc.exe" stop GdcSecureProxy | Out-Null
    $svc.WaitForStatus('Stopped',[TimeSpan]::FromSeconds(15))
}
# Closing the pipe stops the bridge and the foreground Funnel in its job.
Start-Sleep -Seconds 2
$routes=& "$env:ProgramFiles\Tailscale\tailscale.exe" serve status --json | ConvertFrom-Json
if($LASTEXITCODE -or !$routes -or @($routes.PSObject.Properties | ForEach-Object Name).Count -ne 0){throw 'Confirm remaining routes before restarting; no other route was changed.'}
if (Get-NetTCPConnection -LocalPort 8020 -State Listen -ErrorAction SilentlyContinue){throw 'Port still in use. Inspect before restarting.'}