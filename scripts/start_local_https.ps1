$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$python = Join-Path $root '.venv\Scripts\python.exe'
$certs = Join-Path $env:LOCALAPPDATA 'OpenGuardKids\local-https'
$cert = Join-Path $certs 'server_fullchain.pem'
$key = Join-Path $certs 'server.key'
$ca = Join-Path $certs 'openguard-local-ca.pem'

Push-Location $root
try {
    if (!(Test-Path -LiteralPath $cert) -and !(Test-Path -LiteralPath $key) -and !(Test-Path -LiteralPath $ca)) {
        & $python -m server.app.core.tls --out-dir $certs --san 127.0.0.1
        if ($LASTEXITCODE) { throw 'Local HTTPS certificate generation failed.' }
        Move-Item -LiteralPath (Join-Path $certs 'ca.pem') -Destination $ca
    }
    foreach ($file in @($ca, $cert, $key)) {
        if (!(Test-Path -LiteralPath $file -PathType Leaf)) { throw "Missing local HTTPS file: $file" }
    }
    # Enrollment PINs live in memory. Share the running dashboard's process.
    if (Get-NetTCPConnection -LocalPort 8443 -State Listen -ErrorAction SilentlyContinue) {
        throw 'Port 8443 is already in use. Check https://127.0.0.1:8443/health.'
    }
    if (Get-NetTCPConnection -LocalPort 8000 -State Listen -ErrorAction SilentlyContinue) {
        $health = Invoke-RestMethod -Uri 'http://127.0.0.1:8000/health' -TimeoutSec 5
        if ($health.app_name -ne 'OpenGuard Kids Central Server' -or $health.status -ne 'healthy') {
            throw 'Port 8000 must serve the local OpenGuard Kids dashboard.'
        }
        $caddy = Join-Path $root '.cache\local-caddy\caddy.exe'
        if (!(Test-Path -LiteralPath $caddy)) {
            $caddy = (Get-Command caddy.exe -CommandType Application -ErrorAction Stop).Source
        }
        & $caddy run --config deploy/caddy/Caddyfile.local --adapter caddyfile
        if ($LASTEXITCODE) { throw 'Local HTTPS proxy failed.' }
        return
    }
    $env:OGK_HOST = '127.0.0.1'
    $env:OGK_PORT = '8443'
    $env:OGK_SSL_CERTFILE = $cert
    $env:OGK_SSL_KEYFILE = $key
    $env:OGK_SSL_CA_CERTS = ''
    & $python -m server.app.main
    if ($LASTEXITCODE) { throw 'Local HTTPS server stopped with an error.' }
} finally { Pop-Location }
