# Windows: install/remove Startup + Desktop shortcuts for the /reentry kit.
# Run in PowerShell:  powershell -ExecutionPolicy Bypass -File .\install_autostart_windows.ps1
# Remove:             powershell -ExecutionPolicy Bypass -File .\install_autostart_windows.ps1 -Remove
param([switch]$Remove)

$ErrorActionPreference = 'Stop'
$HERE = Split-Path -Parent $MyInvocation.MyCommand.Path
$Startup = [Environment]::GetFolderPath('Startup')
$Desktop = [Environment]::GetFolderPath('Desktop')
$StartupLink = Join-Path $Startup 'BB9900-Reentry.lnk'
$DesktopLink = Join-Path $Desktop 'BB9900-Reentry.lnk'

if ($Remove) {
    Remove-Item $StartupLink -ErrorAction SilentlyContinue
    Remove-Item $DesktopLink -ErrorAction SilentlyContinue
    Write-Host "Removed Windows Startup and Desktop shortcuts."
    exit 0
}

$pyw = $null
$cmd = Get-Command pythonw.exe -ErrorAction SilentlyContinue
if ($cmd) { $pyw = $cmd.Source }
if (-not $pyw) {
    $cmd = Get-Command python.exe -ErrorAction SilentlyContinue
    if ($cmd) {
        $cand = Join-Path (Split-Path $cmd.Source) 'pythonw.exe'
        if (Test-Path $cand) { $pyw = $cand }
    }
}
if (-not $pyw) {
    Write-Error "Python 3 was not found (pythonw.exe). Install Python 3 from python.org with the Tcl/Tk option, then run this script again."
    exit 1
}

$ws = New-Object -ComObject WScript.Shell
$sc = $ws.CreateShortcut($StartupLink)
$sc.TargetPath = $pyw
$sc.Arguments = "`"$HERE\kit.py`" start"
$sc.WorkingDirectory = $HERE
$sc.WindowStyle = 7
$sc.Description = 'BB 9900 TLS 1.2 /reentry kit (background server)'
$sc.Save()

$sc2 = $ws.CreateShortcut($DesktopLink)
$sc2.TargetPath = $pyw
$sc2.Arguments = "`"$HERE\gui.py`""
$sc2.WorkingDirectory = $HERE
$sc2.Description = 'BB 9900 TLS 1.2 /reentry kit'
$ico = Join-Path $HERE 'icon.ico'
if (Test-Path $ico) { $sc2.IconLocation = "$ico,0" }
$sc2.Save()

Write-Host "Installed:"
Write-Host "  startup: $StartupLink"
Write-Host "  desktop: $DesktopLink"
Write-Host "Stop/remove with kit.py stop or -Remove."
