#Requires -Version 5.1
param(
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$BinaryHash,
    [switch]$Elevated
)
$ErrorActionPreference = 'Stop'

$base = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'GdcSecure'
$source = Join-Path $PSScriptRoot 'publish\SecureBridge.exe'
$target = Join-Path $base 'SecureBridge.exe'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$admin = ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

function Assert-Hash([string]$Path, [string]$Expected) {
    if ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -ne $Expected) {
        throw "SHA256 が一致しません（$Path）。"
    }
}

function Get-LockedHash([IO.Stream]$Stream) {
    $Stream.Position = 0
    (Get-FileHash -InputStream $Stream -Algorithm SHA256).Hash
}

try {
    if (!$Elevated) {
        if ($admin) { throw '本人のデスクトップにショートカットを作るため、通常権限から起動してください。' }
        Assert-Hash $source $BinaryHash
        $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $arguments = '-NoProfile -ExecutionPolicy Bypass -File "{0}" -BinaryHash {1} -Elevated' -f $PSCommandPath, $BinaryHash
        $process = Start-Process -FilePath $powershell -ArgumentList $arguments -Verb RunAs -WindowStyle Hidden -Wait -PassThru
        if ($process.ExitCode -ne 0) { throw "差し替えに失敗しました（終了コード $($process.ExitCode)）。ログは $base にあります。" }

        $desktop = [Environment]::GetFolderPath('Desktop')
        $shell = New-Object -ComObject WScript.Shell
        foreach ($shortcut in @{'Gemini 接続' = 'gui'; 'Gemini 接続を停止' = 'stop'}.GetEnumerator()) {
            $linkPath = Join-Path $desktop ($shortcut.Key + '.lnk')
            if ([IO.File]::Exists($linkPath)) { [IO.File]::Delete($linkPath) }
            $link = $shell.CreateShortcut($linkPath)
            $link.TargetPath = $target
            $link.Arguments = $shortcut.Value
            $link.WorkingDirectory = $base
            $link.Save()
        }
        $log = Get-ChildItem -LiteralPath $base -Filter 'update-*.log' -File | Sort-Object Name -Descending | Select-Object -First 1
        Write-Host "差し替えが完了しました。ログ　$($log.FullName)"
        exit 0
    }

    if (!$admin) { throw '差し替えには管理者権限が必要です。' }
    if ((Get-Item -Force -LiteralPath $base).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw '導入先が再解析ポイントです。'
    }
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $logPath = Join-Path $base "update-$stamp.log"
    Start-Transcript -LiteralPath $logPath -NoClobber | Out-Null
    try {
        $service = Get-CimInstance Win32_Service -Filter "Name='GdcSecureProxy'"
        if ($service.StartName -ne 'NT SERVICE\GdcSecureProxy' -or $service.PathName -ne ('"' + $target + '"') -or $service.State -ne 'Stopped') {
            throw 'サービスのアカウント、登録パス、停止状態を確認してください。'
        }
        foreach ($path in @($source, $target)) {
            $file = Get-Item -Force -LiteralPath $path
            if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                throw "通常の実行ファイルを指定してください　$path"
            }
        }
        Assert-Hash $source $BinaryHash
        $backup = "$target.$stamp.bak"
        if (Test-Path -LiteralPath $backup) { throw '同名の退避ファイルがあります。' }
        $oldHash = (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash
        Copy-Item -LiteralPath $target -Destination $backup
        Assert-Hash $backup $oldHash
        # Copy-Item の書き込みだけを共有し、照合と probe 設定が済むまで読み込み・実行・削除を防ぐ。
        $locked = [IO.FileStream]::new($target, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::Write, 1)
        try {
            if ((Get-LockedHash $locked) -ne $oldHash -or (Get-Service GdcSecureProxy).Status -ne 'Stopped') {
                throw '退避後に実行ファイルまたはサービスの状態が変わりました。'
            }
            try {
                Copy-Item -LiteralPath $source -Destination $target -Force
                if ((Get-LockedHash $locked) -ne $BinaryHash) { throw '差し替え後の SHA256 が一致しません。' }
                & "$PSScriptRoot\Set-Mode.ps1" -Mode probe
                if (!$?) { throw 'probe モードの設定に失敗しました。' }
            } catch {
                Copy-Item -LiteralPath $backup -Destination $target -Force
                if ((Get-LockedHash $locked) -ne $oldHash) { throw "復旧を確認できません。退避先　$backup" }
                throw
            }
        } finally { $locked.Dispose() }
        Write-Host "差し替えが完了しました。退避先　$backup"
    } catch {
        Write-Error -ErrorRecord $_ -ErrorAction Continue
        throw
    } finally {
        Stop-Transcript | Out-Null
    }
} catch {
    Write-Error -ErrorRecord $_ -ErrorAction Continue
    exit 1
}
