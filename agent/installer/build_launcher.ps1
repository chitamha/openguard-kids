$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$compiler = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$exe = Join-Path $root 'dist\dev\OpenGuard Kids.exe'
$icon = Join-Path $root '.cache\agent-launcher.ico'
Push-Location $root
try {
    New-Item -ItemType Directory -Force -Path '.cache','dist\dev' | Out-Null
    & '.\.venv\Scripts\python.exe' -c "from agent.ui.tray import create_tray_icon_image; create_tray_icon_image('#6146ce', 256).save('.cache/agent-launcher.ico', sizes=[(n,n) for n in (16,24,32,48,64,128,256)])"
    if ($LASTEXITCODE) { throw 'Cannot create agent icon.' }
    & $compiler /nologo /target:winexe /optimize+ "/win32icon:$icon" "/out:$exe" /reference:System.ServiceProcess.dll /reference:System.Windows.Forms.dll /reference:System.Drawing.dll (Join-Path $PSScriptRoot 'AgentLauncher.cs')
    if ($LASTEXITCODE) { throw 'Cannot build Agent launcher.' }
    $check = Start-Process -FilePath $exe -ArgumentList '--check' -WindowStyle Hidden -PassThru -Wait
    if ($check.ExitCode) { throw 'Check that the Windows service and .venv are installed.' }
    $desktop = [Environment]::GetFolderPath('DesktopDirectory')
    $path = Join-Path $desktop 'OpenGuard Kids.lnk'
    $shell = New-Object -ComObject WScript.Shell
    $shortcut = $shell.CreateShortcut($path)
    if ((Test-Path -LiteralPath $path) -and $shortcut.TargetPath -notin @($exe, (Join-Path $root 'OpenGuard Kids.exe'))) { throw 'Desktop shortcut already exists for another app.' }
    $shortcut.TargetPath = $exe
    $shortcut.WorkingDirectory = $root
    $shortcut.IconLocation = "$exe,0"
    $shortcut.Description = 'OpenGuard Kids Agent'
    $shortcut.Save()
    Write-Output $path
} finally {
    Pop-Location
}
