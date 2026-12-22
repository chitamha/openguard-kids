param([switch]$ReuseBundle, [string]$OutputDirectory = 'dist', [string]$LocalCaPath)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
$net = "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319"
$compiler = "$net\csc.exe"
Push-Location $root
try {
    if ($ReuseBundle -and $LocalCaPath) { throw 'A new CA requires freezing the Agent again.' }
    if (!$ReuseBundle) { & "$PSScriptRoot\freeze.ps1" -LocalCaPath $LocalCaPath }
    $folder = "$root\.cache\ogk-bundle\OpenGuardAgent"
    $work = "$root\.cache\ogk-setup"
    $dist = Join-Path $root $OutputDirectory
    New-Item -ItemType Directory -Force -Path $dist,$work | Out-Null
    $options = @('/nologo','/target:winexe','/platform:x64','/optimize+',"/win32icon:$root\.cache\agent-launcher.ico",'/r:System.ServiceProcess.dll','/r:System.Windows.Forms.dll','/r:System.Drawing.dll')
    & $compiler @options /define:PACKAGED "/out:$folder\OpenGuard Kids.exe" "$PSScriptRoot\..\AgentLauncher.cs"
    if ($LASTEXITCODE) { throw 'Launcher compilation failed' }
    $options += @('/r:Microsoft.CSharp.dll','/r:System.Xaml.dll','/r:System.Web.Extensions.dll','/r:System.IO.Compression.dll','/r:System.IO.Compression.FileSystem.dll',"/r:$net\WPF\WindowsBase.dll","/r:$net\WPF\PresentationCore.dll","/r:$net\WPF\PresentationFramework.dll","/resource:$PSScriptRoot\Wizard.xaml,Wizard.xaml","$PSScriptRoot\Wizard.cs","$PSScriptRoot\Package.cs")
    $resources = "$work\fonts.resources"
    $writer = New-Object System.Resources.ResourceWriter($resources)
    try {
        foreach ($file in (Get-ChildItem "$PSScriptRoot\fonts\*.ttf")) {
            $writer.AddResource("fonts/$($file.Name.ToLowerInvariant())", [IO.File]::OpenRead($file.FullName), $true)
        }
    } finally { $writer.Dispose() }
    Copy-Item -LiteralPath "$root\dashboard\static\fonts\be-vietnam-pro\LICENSE" -Destination "$folder\OFL.txt"
    & $compiler "/out:$folder\Uninstall.exe" "/resource:$resources,Uninstall.g.resources" @options
    if ($LASTEXITCODE) { throw 'Uninstaller compilation failed' }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = "$work\agent.zip"
    if (Test-Path -LiteralPath $archive) { Remove-Item -LiteralPath $archive }
    [IO.Compression.ZipFile]::CreateFromDirectory($folder, $archive)
    & $compiler "/out:$dist\OpenGuardKids-Setup.exe" "/resource:$resources,OpenGuardKids-Setup.g.resources" "/resource:$archive,agent.zip" @options
    if ($LASTEXITCODE) { throw 'Setup compilation failed' }
    & $compiler /nologo /platform:x64 "/out:$work\VerifyPayload.exe" "$PSScriptRoot\VerifyPayload.cs"
    if ($LASTEXITCODE) { throw 'Verification tool compilation failed' }
    & "$work\VerifyPayload.exe" "$dist\OpenGuardKids-Setup.exe" $folder $work
    if ($LASTEXITCODE) { throw 'Packaged Agent smoke test failed' }
    Get-Item "$dist\OpenGuardKids-Setup.exe" | Select-Object FullName,Length
} finally { Pop-Location }
