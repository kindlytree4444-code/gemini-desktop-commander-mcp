#Requires -RunAsAdministrator
#Requires -Version 5.1
param([Parameter(Mandatory)][ValidateSet('probe','read','write')][string]$Mode,
      [string]$Redirect)
$ErrorActionPreference='Stop'
$base=Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'GdcSecure'
$file=Join-Path $base 'service.json'
$work=Join-Path $base 'work'
$svc=Get-CimInstance Win32_Service -Filter "Name='GdcSecureProxy'"
if($svc.State -ne 'Stopped' -or $svc.StartName -ne 'NT SERVICE\GdcSecureProxy' -or
   $svc.PathName -ne ('"'+$base+'\SecureBridge.exe"')){throw 'Check service identity and stop it first.'}
foreach($path in @($base,$file)){
    if((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unexpected link'}
}
$cfg=Get-Content -Raw -LiteralPath $file | ConvertFrom-Json
$next=@{host=$cfg.host;user=$cfg.user}
if($Mode -ne 'probe'){
    if($Redirect -cnotmatch '\Ahttps://oauth-redirect\.googleusercontent\.com/r/user_bound_custom-mcp-[a-z0-9_-]{1,160}\z'){throw 'Use the exact production callback verified during the probe.'}
    if($Mode -eq 'write' -and ($cfg.maxMode -cne 'read' -or $cfg.redirect -cne $Redirect)){throw 'Complete read-only testing first.'}
    $next.maxMode=$Mode
    $next.redirect=$Redirect
}
if($Mode -ne 'probe' -or (Test-Path -LiteralPath $work)){
    $sid=([Security.Principal.NTAccount]$svc.StartName).Translate([Security.Principal.SecurityIdentifier])
    $user=[Security.Principal.SecurityIdentifier]$cfg.user
    if(!(Test-Path -LiteralPath $work)){New-Item -ItemType Directory -Path $work | Out-Null}
    $dir=Get-Item -Force -LiteralPath $work
    if(!$dir.PSIsContainer -or ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Unexpected work directory'}
    $acl=Get-Acl -LiteralPath $work
    if($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin @('S-1-5-32-544','S-1-5-18',[Security.Principal.WindowsIdentity]::GetCurrent().User.Value)){throw 'Unexpected directory owner'}
    # AddFile is directory-only. Inheriting that bit would grant WriteData on files.
    $add=if($Mode -eq 'write'){"(A;;0x2;;;$sid)"}else{''}
    $acl.SetSecurityDescriptorSddlForm("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;$sid)(A;OICI;FRFX;;;$user)$add")
    Set-Acl -LiteralPath $work -AclObject $acl
}
$temp=Join-Path $base ([IO.Path]::GetRandomFileName())
[IO.File]::WriteAllText($temp,($next|ConvertTo-Json -Compress),[Text.Encoding]::ASCII)
if((Get-Service GdcSecureProxy).Status -ne 'Stopped'){throw 'Service started during configuration'}
[IO.File]::Replace($temp,$file,(Join-Path $base ([IO.Path]::GetRandomFileName()+'.bak')))
Write-Host "Service remains stopped. Maximum mode: $Mode"
