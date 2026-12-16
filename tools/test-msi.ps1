# Installs the built MSI silently, checks files and shortcuts, starts the installed app,
# closes it, then uninstalls and checks cleanup.
$ErrorActionPreference = "Stop"
$msi = Join-Path (Split-Path -Parent $PSScriptRoot) "artifacts\SureBrowser-1.1.1-x64.msi"
$log = Join-Path $env:TEMP "surebrowser-msi-install.log"
$installDir = Join-Path $env:LOCALAPPDATA "Programs\SureBrowser"
$startMenu = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\Sure Browser\Sure Browser.lnk"
$desktop = Join-Path ([Environment]::GetFolderPath("Desktop")) "Sure Browser.lnk"

$p = Start-Process msiexec.exe -ArgumentList @("/i", "`"$msi`"", "/qn", "/norestart", "/l*v", "`"$log`"") -Wait -PassThru
Write-Output "INSTALL_EXIT=$($p.ExitCode)"
$exe = Join-Path $installDir "SureBrowser.exe"
Write-Output "INSTALLED_EXE=$(Test-Path $exe)"
if (-not (Test-Path $exe)) {
    if (Test-Path $log) { Get-Content $log -Tail 25 }
    exit 1
}
$v = (Get-Item $exe).VersionInfo
$fileCount = @(Get-ChildItem $installDir -Recurse -File).Count
Write-Output "VERSION=$($v.ProductVersion) PRODUCT=$($v.ProductName) FILES=$fileCount"
Write-Output "START_MENU_SHORTCUT=$(Test-Path $startMenu) DESKTOP_SHORTCUT=$(Test-Path $desktop)"

$proc = Start-Process -FilePath $exe -PassThru
Start-Sleep -Seconds 7
$proc.Refresh()
if ($proc.HasExited) {
    Write-Output "INSTALLED_APP_EXITED_EARLY=$($proc.ExitCode)"
} else {
    Write-Output "INSTALLED_APP_RUNNING title=[$($proc.MainWindowTitle)] responding=$($proc.Responding)"
    $proc.CloseMainWindow() | Out-Null
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    if (-not $proc.WaitForExit(15000)) {
        Write-Output "INSTALLED_APP_FORCE_KILL"
        try { $proc.Kill() } catch { }
    } else {
        Write-Output "INSTALLED_APP_EXITED code=$($proc.ExitCode) after $([math]::Round($sw.Elapsed.TotalSeconds, 2))s"
    }
}

$u = Start-Process msiexec.exe -ArgumentList @("/x", "`"$msi`"", "/qn", "/norestart") -Wait -PassThru
Write-Output "UNINSTALL_EXIT=$($u.ExitCode)"
Write-Output "INSTALL_DIR_AFTER_UNINSTALL=$(Test-Path $installDir)"
Write-Output "SHORTCUTS_AFTER_UNINSTALL start=$(Test-Path $startMenu) desktop=$(Test-Path $desktop)"
