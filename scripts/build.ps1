# Builds TrustAV release binaries and the Inno Setup installer.
# Usage: powershell -ExecutionPolicy Bypass -File scripts\build.ps1 [-Version 0.1.0] [-SkipInstaller]
param(
    [string]$Version = '0.1.0',
    [switch]$SkipInstaller
)

. (Join-Path $PSScriptRoot 'env.ps1')
$root = $script:TrustAvRoot
Push-Location $root
try {
    Write-Host '== Building release binaries ==' -ForegroundColor Cyan
    $previousEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    & cargo "+$($script:TrustAvToolchain)" build --release -p trustav-service -p trustav-ui -p trustav-amsi -p trustav-cli
    $cargoCode = $LASTEXITCODE
    $ErrorActionPreference = $previousEap
    if ($cargoCode -ne 0) { throw "cargo build failed with exit code $cargoCode" }

    $release = Join-Path $root 'target\release'
    $payload = Join-Path $root 'dist\payload'
    if (Test-Path $payload) { Remove-Item $payload -Recurse -Force }
    New-Item -ItemType Directory -Force (Join-Path $payload 'x64'), (Join-Path $payload 'x86') | Out-Null

    $required = @('TrustAV.exe', 'trustav-service.exe', 'trustav_amsi.dll')
    foreach ($f in $required) {
        $src = Join-Path $release $f
        if (-not (Test-Path $src)) { throw "Не найден собранный файл: $src" }
    }
    Copy-Item (Join-Path $release 'TrustAV.exe') $payload -Force
    Copy-Item (Join-Path $release 'trustav-service.exe') $payload -Force
    Copy-Item (Join-Path $release 'trustav_amsi.dll') (Join-Path $payload 'x64\trustav_amsi.dll') -Force

    $x86 = Join-Path $root 'target\i686-pc-windows-gnu\release\trustav_amsi.dll'
    if (Test-Path $x86) {
        Copy-Item $x86 (Join-Path $payload 'x86\trustav_amsi.dll') -Force
        Write-Host 'x86 AMSI provider included'
    } else {
        Remove-Item (Join-Path $payload 'x86') -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host 'x86 AMSI provider not built: installer will register x64 only' -ForegroundColor Yellow
    }

    # Developer tools kept outside the payload.
    $tools = Join-Path $root 'dist\tools'
    New-Item -ItemType Directory -Force $tools | Out-Null
    Copy-Item (Join-Path $release 'trustav-tool.exe') $tools -Force

    if (-not $SkipInstaller) {
        $iscc = Get-TrustAvIscc
        if (-not $iscc) {
            Write-Host 'ISCC.exe (Inno Setup 6.7+) не найден — установщик не собран' -ForegroundColor Yellow
        } else {
            Write-Host "== Building installer with $iscc ==" -ForegroundColor Cyan
            $iss = Join-Path $root 'installer\TrustAV.iss'
            & $iscc "/DAppVersion=$Version" $iss
            if ($LASTEXITCODE -ne 0) { throw "ISCC failed with exit code $LASTEXITCODE" }
            $setup = Join-Path $root "dist\TrustAV-Setup-$Version.exe"
            if (-not (Test-Path $setup)) { throw "Установщик не найден: $setup" }
            $hash = (Get-FileHash $setup -Algorithm SHA256).Hash.ToLower()
            "Installer: $setup"
            "SHA-256:   $hash"
            Set-Content -Path (Join-Path $root "dist\TrustAV-Setup-$Version.exe.sha256") -Value "$hash  TrustAV-Setup-$Version.exe" -Encoding ascii
        }
    }
    Write-Host '== Build finished ==' -ForegroundColor Green
} finally {
    Pop-Location
}
