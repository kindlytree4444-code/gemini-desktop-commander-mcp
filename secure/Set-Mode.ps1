#Requires -RunAsAdministrator
#Requires -Version 5.1
param([Parameter(Mandatory)][ValidateSet('probe','read','write')][string]$Mode,
      [string]$Redirect,
      [switch]$ClearRedirect)
$ErrorActionPreference='Stop'
if($ClearRedirect -and $Mode -ne 'probe'){throw '-ClearRedirect is only supported in probe mode.'}
if($Mode -eq 'probe' -and $PSBoundParameters.ContainsKey('Redirect')){throw 'Probe mode does not accept -Redirect. Pin the callback in read mode.'}
$callbackPattern='\Ahttps://oauth-redirect\.googleusercontent\.com/r/user_bound_custom-mcp-[a-z0-9_-]{1,160}\z'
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
    if($Redirect -cnotmatch $callbackPattern){throw 'Use the exact production callback verified during the probe.'}
    if($Mode -eq 'write' -and ($cfg.maxMode -cne 'read' -or $cfg.redirect -cne $Redirect)){throw 'Complete read-only testing first.'}
    $next.maxMode=$Mode
    $next.redirect=$Redirect
}elseif(!$ClearRedirect -and $null -ne $cfg.PSObject.Properties['redirect']){
    # Fail instead of silently dropping the pin; -ClearRedirect discards it explicitly.
    if($cfg.redirect -isnot [string] -or $cfg.redirect -cnotmatch $callbackPattern){throw 'The pinned callback in the configuration is invalid. Use -ClearRedirect to discard it.'}
    $next.redirect=$cfg.redirect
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
    $acl.SetSecurityDescriptorSddlForm("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;$sid)(A;OICI;FRFX;;;$user)$add(A;OICIIO;FR;;;OW)")
    Set-Acl -LiteralPath $work -AclObject $acl

    $adminSid=[Security.Principal.SecurityIdentifier]'S-1-5-32-544'
    $processed=0
    $skipped=0
    foreach($item in (Get-ChildItem -LiteralPath $work -Force)){
        if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){
            Write-Warning 'Skipped a reparse point in work.'
            $skipped++
            continue
        }
        if($item.PSIsContainer){throw 'Unexpected subdirectory in work'}

        $fileAcl=Get-Acl -LiteralPath $item.FullName
        $fileAcl.SetOwner($adminSid)
        $fileAcl.SetAccessRuleProtection($false,$false)
        foreach($rule in $fileAcl.GetAccessRules($true,$false,[Security.Principal.SecurityIdentifier])){
            $fileAcl.RemoveAccessRuleSpecific($rule)
        }
        Set-Acl -LiteralPath $item.FullName -AclObject $fileAcl
        $processed++
    }
    Write-Host "Processed files: $processed. Skipped items: $skipped."
}
$temp=Join-Path $base ([IO.Path]::GetRandomFileName())
try{
    [IO.File]::WriteAllText($temp,($next|ConvertTo-Json -Compress),[Text.Encoding]::ASCII)
    if((Get-Service GdcSecureProxy).Status -ne 'Stopped'){throw 'Service started during configuration'}
    # No backup copy: it would keep the pinned callback after -ClearRedirect. A plain $null becomes '' here.
    [IO.File]::Replace($temp,$file,[NullString]::Value)
}finally{if(Test-Path -LiteralPath $temp){Remove-Item -LiteralPath $temp -Force}}
$pinned=if($next.ContainsKey('redirect')){'yes'}else{'no'}
Write-Host "Service remains stopped. Maximum mode: $Mode. Callback pinned: $pinned"
