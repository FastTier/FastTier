<#
.SYNOPSIS
    Local dev / test helper for FastTier on Windows.

.DESCRIPTION
    Applies the toolchain environment this machine needs (protoc, libclang, 7z
    shim, cargo git TLS workaround), then runs one target. Targets that start a
    server keep running in the foreground.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File script/dev.ps1 -Target web
    powershell -ExecutionPolicy Bypass -File script/dev.ps1 -Target test-all
    powershell -ExecutionPolicy Bypass -File script/dev.ps1 -Target test-core -Filter easytier
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet('env', 'install', 'web', 'api', 'lib', 'app', 'build', 'core',
        'platform-api', 'test-lib', 'test-app', 'test-web', 'test-core', 'test-all')]
    [string]$Target = 'web',

    # Backend the web dev server proxies /api to.
    [string]$Api = 'http://localhost:11211',

    [int]$Port = 5173,

    # Cargo package for test-core.
    [string]$Filter,

    # Forwarded to the program started by web / api / core.
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$Extra
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot

function Initialize-DevEnv {
    $protoc = Join-Path $root 'target\protoc\bin\protoc.exe'
    if (Test-Path $protoc) { $env:PROTOC = $protoc }

    $libclang = Join-Path $root 'target\libclang\libclang-18.1.1.data\platlib\clang\native'
    if (Test-Path $libclang) { $env:LIBCLANG_PATH = $libclang }

    # 7z.exe shim used by thunk-rs when unpacking dependencies.
    $tools = Join-Path $root 'target\tools'
    if ((Test-Path $tools) -and ($env:PATH -notlike "*$tools*")) {
        $env:PATH = "$tools;$env:PATH"
    }

    # This git build fails TLS verification on cargo's git dependencies.
    $env:CARGO_NET_GIT_FETCH_WITH_CLI = 'true'
    $env:GIT_CONFIG_COUNT = '1'
    $env:GIT_CONFIG_KEY_0 = 'http.sslBackend'
    $env:GIT_CONFIG_VALUE_0 = 'openssl'

    # vitest / vite-node fetch modules into %TEMP%, where this machine rejects
    # some writes (EPERM / EBUSY). Keep temporary files inside the repo.
    $temp = Join-Path $root 'target\tmp'
    if (-not (Test-Path $temp)) { New-Item -ItemType Directory -Path $temp -Force | Out-Null }
    $env:TEMP = $temp
    $env:TMP = $temp
    $env:TMPDIR = $temp
}

function Invoke-Pnpm {
    param([string]$Dir, [string[]]$PnpmArgs)
    Write-Host "==> pnpm $($PnpmArgs -join ' ')  ($Dir)" -ForegroundColor Cyan
    Push-Location (Join-Path $root $Dir)
    try { & pnpm @PnpmArgs } finally { Pop-Location }
    if ($LASTEXITCODE -ne 0) { throw "pnpm $($PnpmArgs -join ' ') exited with $LASTEXITCODE" }
}

function Invoke-Cargo {
    param([string[]]$CargoArgs)
    Write-Host "==> cargo $($CargoArgs -join ' ')" -ForegroundColor Cyan
    Push-Location $root
    try { & cargo @CargoArgs } finally { Pop-Location }
    if ($LASTEXITCODE -ne 0) { throw "cargo $($CargoArgs -join ' ') exited with $LASTEXITCODE" }
}

# TUN / packet capture tests load these next to the test binaries.
function Copy-TestDlls {
    $src = Join-Path $root 'easytier\third_party\x86_64'
    $dst = Join-Path $root 'target\debug\deps'
    if (-not (Test-Path $dst)) { New-Item -ItemType Directory -Path $dst -Force | Out-Null }
    foreach ($dll in 'wintun.dll', 'Packet.dll') {
        $from = Join-Path $src $dll
        if (Test-Path $from) { Copy-Item $from $dst -Force }
    }
}

# vitest occasionally hits a transient EPERM when parallel workers write the same
# fetched module into the temp dir, so give a failed run one more chance.
function Invoke-Vitest {
    param([string]$Dir, [string[]]$PnpmArgs)
    try {
        Invoke-Pnpm $Dir $PnpmArgs
    }
    catch {
        Write-Host 'vitest failed; retrying once (transient temp-file error)' -ForegroundColor Yellow
        Invoke-Pnpm $Dir $PnpmArgs
    }
}

# A crashed run can leave the preview server holding the test port, which makes
# the next run fail with ERR_CONNECTION_REFUSED halfway through.
function Clear-TestPort {
    param([int]$Port = 5198)
    Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue |
        Where-Object { (Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName -eq 'node' } |
        ForEach-Object {
            Write-Host "stopping stale test server on port $Port (pid $($_.OwningProcess))" -ForegroundColor Yellow
            Stop-Process -Id $_.OwningProcess -Force -ErrorAction SilentlyContinue
        }
}

# Browser tests need Playwright Chromium; fall back to an installed Edge.
function Invoke-WebTests {
    $browsers = Join-Path $env:LOCALAPPDATA 'ms-playwright'
    $bundled = @()
    if (Test-Path $browsers) {
        $bundled = @(Get-ChildItem $browsers -Directory -Filter 'chromium-*' -ErrorAction SilentlyContinue)
    }
    if (-not $bundled -and -not $env:PLAYWRIGHT_CHANNEL) {
        $edge = 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'
        if (Test-Path $edge) {
            $env:PLAYWRIGHT_CHANNEL = 'msedge'
            Write-Host 'Playwright Chromium is not installed; using Edge (PLAYWRIGHT_CHANNEL=msedge).' -ForegroundColor Yellow
        }
        else {
            throw 'No Playwright browser: pnpm --dir easytier-web/frontend exec playwright install chromium'
        }
    }
    Clear-TestPort
    try {
        Invoke-Pnpm 'easytier-web/frontend' @('test:browser')
    }
    catch {
        # The preview server dies occasionally on this machine; one retry is cheap.
        Write-Host 'web console suite failed; retrying once' -ForegroundColor Yellow
        Clear-TestPort
        Invoke-Pnpm 'easytier-web/frontend' @('test:browser')
    }
}

Initialize-DevEnv

switch ($Target) {
    'env' {
        Write-Host "root          : $root"
        Write-Host "PROTOC        : $env:PROTOC"
        Write-Host "LIBCLANG_PATH : $env:LIBCLANG_PATH"
        Write-Host "CARGO         : $((& cargo --version) -join ' ')"
        Write-Host "NODE          : $((& node --version) -join ' ')"
        Write-Host "PNPM          : $((& pnpm --version) -join ' ')"
    }

    'install' {
        Invoke-Pnpm '.' @('-r', 'install')
    }

    'web' {
        Invoke-Pnpm 'easytier-web/frontend-lib' @('build')
        $env:API_BASE_URL = $Api
        Write-Host "==> vite ($Port), API proxy -> $Api" -ForegroundColor Cyan
        Invoke-Pnpm 'easytier-web/frontend' (@('exec', 'vite', '--host', '127.0.0.1', '--port', "$Port", '--strictPort') + $Extra)
    }

    'api' {
        Invoke-Cargo (@('run', '-p', 'easytier-web', '--', '--no-web') + $Extra)
    }

    'platform-api' {
        $env:CARGO_TARGET_DIR = Join-Path $root 'target\platform'
        $database = Join-Path $env:CARGO_TARGET_DIR 'dev.db'
        Invoke-Cargo (@('run', '-p', 'fasttier-platform-server', '--', '--listen', '127.0.0.1:8788', '--database', $database) + $Extra)
    }

    'lib' {
        Invoke-Pnpm 'easytier-web/frontend-lib' @('dev')
    }

    'app' {
        Invoke-Pnpm 'easytier-gui' @('tauri', 'dev')
    }

    'build' {
        Invoke-Cargo @('build', '-p', 'easytier')
    }

    'core' {
        Invoke-Cargo (@('run', '-p', 'easytier', '--bin', 'easytier-core', '--') + $Extra)
    }

    'test-lib' {
        Invoke-Vitest 'easytier-web/frontend-lib' @('test:config-ui', '--', '--no-file-parallelism')
    }

    'test-app' {
        Invoke-Vitest 'easytier-gui' @('exec', 'vitest', 'run', '--no-file-parallelism')
    }

    'test-web' {
        Invoke-WebTests
    }

    'test-core' {
        Copy-TestDlls
        $package = if ($Filter) { $Filter } else { 'easytier-core' }
        Invoke-Cargo (@('test', '-p', $package) + $Extra)
    }

    'test-all' {
        $package = if ($Filter) { $Filter } else { 'easytier-core' }
        $suites = [ordered]@{
            'frontend-lib' = { Invoke-Vitest 'easytier-web/frontend-lib' @('test:config-ui', '--', '--no-file-parallelism') }
            'app'          = { Invoke-Vitest 'easytier-gui' @('exec', 'vitest', 'run', '--no-file-parallelism') }
            'web'          = { Invoke-WebTests }
            'rust-core'    = {
                Copy-TestDlls
                Invoke-Cargo @('test', '-p', $package)
            }
        }

        $failed = @()
        foreach ($name in $suites.Keys) {
            Write-Host "`n===== $name =====" -ForegroundColor Magenta
            try {
                & $suites[$name]
            }
            catch {
                Write-Host $_ -ForegroundColor Red
                $failed += $name
            }
        }
        Write-Host ''
        if ($failed.Count -eq 0) {
            Write-Host 'All suites passed.' -ForegroundColor Green
        }
        else {
            Write-Host "Failed suites: $($failed -join ', ')" -ForegroundColor Red
            exit 1
        }
    }
}
