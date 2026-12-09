#Requires -RunAsAdministrator
#Requires -Version 5.1
param([Parameter(Mandatory)][ValidatePattern('^S-1-5-21-[0-9-]+$')][string]$UserSid,
      [Parameter(Mandatory)][ValidatePattern('^[a-z0-9-]+\.[a-z0-9-]+\.ts\.net$')][string]$PublicHost,
      [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$BinaryHash)
$ErrorActionPreference='Stop'
$base=Join-Path $env:ProgramFiles GdcSecure
$svc='GdcSecureProxy'
$source=Join-Path $PSScriptRoot 'publish\SecureBridge.exe'
$sc="$env:SystemRoot\System32\sc.exe"
if((Test-Path -LiteralPath $base) -or (Get-Service $svc -ErrorAction SilentlyContinue)) {throw 'Installation already exists; not overwriting.'}
if((Get-FileHash -LiteralPath $source).Hash -ne $BinaryHash) {throw 'Unexpected artifact'}
if(Get-NetTCPConnection -State Listen -LocalPort 8020 -ErrorAction SilentlyContinue){throw 'Port conflict'}
New-Item -ItemType Directory -Path $base -ErrorAction Stop | Out-Null
$exe="$base\SecureBridge.exe"
Copy-Item -LiteralPath $source -Destination $exe
if((Get-FileHash -LiteralPath $exe).Hash -ne $BinaryHash){throw 'Copy mismatch'}
@{host=$PublicHost.ToLowerInvariant();user=$UserSid} | ConvertTo-Json -Compress | Set-Content "$base\service.json" -Encoding Ascii
$account="NT SERVICE\$svc"
New-Service -Name $svc -DisplayName 'Gemini Desktop Commander - isolated proxy' -BinaryPathName ('"'+$exe+'"') -StartupType Disabled | Out-Null
& $sc config $svc obj= $account
if($LASTEXITCODE){throw 'Service account setup failed. Do not start.'}
& $sc sidtype $svc unrestricted
if($LASTEXITCODE){throw 'Service SID setup failed.'}
& $sc privs $svc SeChangeNotifyPrivilege
if($LASTEXITCODE){throw 'Service privilege restriction failed.'}
& $sc config $svc start= demand
if($LASTEXITCODE){throw 'Service start policy setup failed.'}
$actual=Get-CimInstance Win32_Service -Filter "Name='GdcSecureProxy'"
if($actual.StartName -ne $account -or $actual.StartMode -ne 'Manual'){throw 'Service identity mismatch'}
# Only allow the selected user to query, start, and stop this one service.
$sddl=(& $sc sdshow $svc | Where-Object {$_ -match '^D:'} | Select-Object -First 1)
if(!$sddl -or !$sddl.StartsWith('D:')){throw 'Cannot read service ACL'}
$acl=[Security.AccessControl.RawSecurityDescriptor]::new($sddl)
$ace=[Security.AccessControl.CommonAce]::new(0,0,0x34,[Security.Principal.SecurityIdentifier]::new($UserSid),$false,$null)
$acl.DiscretionaryAcl.InsertAce($acl.DiscretionaryAcl.Count,$ace)
& $sc sdset $svc $acl.GetSddlForm([Security.AccessControl.AccessControlSections]::All)
if($LASTEXITCODE){throw 'Service ACL setup failed.'}
Write-Host 'Probe installed, stopped. No network route was created.'