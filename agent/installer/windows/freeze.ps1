param([string]$LocalCaPath)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
Push-Location $root
try {
    $python = '.\.venv\Scripts\python.exe'
    New-Item -ItemType Directory -Force -Path '.cache' | Out-Null
    & $python -c "from agent.ui.tray import create_tray_icon_image; create_tray_icon_image('#6146ce', 256).save('.cache/agent-launcher.ico', sizes=[(n,n) for n in (16,24,32,48,64,128,256)])"
    if ($LASTEXITCODE) { throw 'Cannot create icon' }
    $dataOptions = @('--add-data', "$PSScriptRoot\fonts:dashboard-fonts")
    if ($LocalCaPath) {
        $ca = Get-Item -LiteralPath $LocalCaPath
        if ($ca.Name -ne 'openguard-local-ca.pem' -or $ca.PSIsContainer) { throw 'Expected openguard-local-ca.pem.' }
        $dataOptions += @('--add-data', "$($ca.FullName):.")
    }
    & $python -m PyInstaller @dataOptions --onedir --windowed --noconfirm --log-level WARN --noupx --paths . `
        --distpath .cache/ogk-bundle --workpath .cache/ogk-work --specpath .cache `
        --name OpenGuardAgent --icon "$root\.cache\agent-launcher.ico" `
        --hidden-import=win32serviceutil --hidden-import=servicemanager --hidden-import=win32service `
        --hidden-import=websockets.asyncio.client --hidden-import=win32ts --hidden-import=win32security --hidden-import=win32pipe `
        --hidden-import=pywintypes --hidden-import=pystray._win32 --hidden-import=tkinter.messagebox `
        --hidden-import=tkinter.simpledialog --hidden-import=PIL.ImageTk --hidden-import=agent.network.dns_proxy `
        --exclude-module pytest --exclude-module numpy --exclude-module matplotlib --exclude-module sqlalchemy `
        --exclude-module IPython --exclude-module pandas agent/installer/windows/frozen_agent.py
    if ($LASTEXITCODE) { throw 'Cannot freeze agent' }
} finally { Pop-Location }

