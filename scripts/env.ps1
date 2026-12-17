# Shared build environment for TrustAV (dot-source from other scripts).
$ErrorActionPreference = 'Stop'
$script:TrustAvRoot = Split-Path -Parent $PSScriptRoot
$script:TrustAvToolchain = 'stable-x86_64-pc-windows-gnu'
$script:TrustAvGnuTriple = 'x86_64-pc-windows-gnu'
$script:TrustAvRustup = Join-Path $env:USERPROFILE '.rustup'
$script:TrustAvSelfContained = Join-Path $script:TrustAvRustup "toolchains\$($script:TrustAvToolchain)\lib\rustlib\$($script:TrustAvGnuTriple)\bin\self-contained"
$script:TrustAvLocalBin = Join-Path $script:TrustAvRoot '.tools\mingw-bin'

$env:Path = @(
    (Join-Path $env:USERPROFILE '.cargo\bin'),
    $script:TrustAvLocalBin,
    $script:TrustAvSelfContained,
    $env:Path
) -join ';'
$env:CARGO_HTTP_TIMEOUT = '120'
$env:CARGO_NET_RETRY = '5'

function Invoke-TrustAvCargo {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$CargoArgs)
    # Windows PowerShell 5 turns cargo's stderr progress lines into terminating
    # errors when $ErrorActionPreference is Stop, so relax it around the call.
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & cargo "+$($script:TrustAvToolchain)" @CargoArgs
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previous
    }
    if ($code -ne 0) { throw "cargo $($CargoArgs -join ' ') failed with exit code $code" }
}

function Get-TrustAvIscc {
    $candidates = @(
        (Join-Path $env:LOCALAPPDATA 'Programs\Inno\ISCC.exe'),
        (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe'),
        (Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe'),
        (Join-Path $env:ProgramFiles 'Inno Setup 6\ISCC.exe')
    )
    foreach ($c in $candidates) { if (Test-Path $c) { return $c } }
    $cmd = Get-Command ISCC.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    return $null
}
