# Builds a signed TrustAV rules pack (.tavpack).
# Usage: powershell -ExecutionPolicy Bypass -File deploy\build_rules_pack.ps1 [-PhishingFeed path] [-VersionCode 2026121701] [-Notes "..."]
param(
    [string]$PhishingFeed = '',
    [long]$VersionCode = 0,
    [string]$Notes = '',
    [string]$KeyPath = ''
)

. (Join-Path $PSScriptRoot '..\scripts\env.ps1')
$root = $script:TrustAvRoot
$src = Join-Path $root 'crates\rules\builtin'
$outDir = Join-Path $root 'dist\rules'
$staging = Join-Path $root 'dist\rules-src'
if (Test-Path $staging) { Remove-Item $staging -Recurse -Force }
New-Item -ItemType Directory -Force $staging, $outDir, (Join-Path $outDir 'stable') | Out-Null
Get-ChildItem $src -File | ForEach-Object { Copy-Item $_.FullName $staging -Force }

if ($PhishingFeed -and (Test-Path $PhishingFeed)) {
    $existing = Get-Content (Join-Path $staging 'phishing.txt') -Encoding UTF8
    $feed = Get-Content $PhishingFeed -Encoding UTF8 | Where-Object { $_ -match '^(https?://)?[A-Za-z0-9._-]+\.[A-Za-z]{2,}' } | ForEach-Object { $_.Trim().ToLower() } | Sort-Object -Unique
    $combined = @($existing) + @($feed)
    Set-Content (Join-Path $staging 'phishing.txt') -Value $combined -Encoding UTF8
    Write-Host "Phishing feed entries: $($feed.Count)"
} else {
    Write-Host 'No external phishing feed supplied; pack uses only built-in heuristics/brands.'
}

if (-not $KeyPath) { $KeyPath = Join-Path $env:LOCALAPPDATA 'TrustAV-keys\rules_signing.key' }
if (-not (Test-Path $KeyPath)) { throw "Ключ подписи не найден: $KeyPath. Создайте его: dist\tools\trustav-tool.exe rules keygen --out `"$KeyPath`"" }

$now = Get-Date
if ($VersionCode -le 0) { $VersionCode = [long]($now.ToString('yyyyMMdd') + '01') }
$version = "{0}.{1}.{2}.{3}" -f $now.Year, $now.Month, $now.Day, ($VersionCode % 100)
if (-not $Notes) { $Notes = "Пакет правил TrustAV от $($now.ToString('yyyy-MM-dd'))" }

$tool = Join-Path $root 'dist\tools\trustav-tool.exe'
if (-not (Test-Path $tool)) { $tool = Join-Path $root 'target\release\trustav-tool.exe' }
if (-not (Test-Path $tool)) { throw 'trustav-tool.exe не найден. Сначала соберите проект (scripts\build.ps1).' }

$outFile = Join-Path $outDir "trustav-rules-$version.tavpack"
& $tool rules pack --dir $staging --key $KeyPath --version $version --version-code $VersionCode --out $outFile --notes $Notes
if ($LASTEXITCODE -ne 0) { throw 'Не удалось собрать пакет правил' }
Copy-Item $outFile (Join-Path $outDir 'stable\trustav-rules.tavpack') -Force
$hash = (Get-FileHash $outFile -Algorithm SHA256).Hash.ToLower()
Set-Content (Join-Path $outDir "trustav-rules-$version.tavpack.sha256") -Value "$hash  trustav-rules-$version.tavpack" -Encoding ascii
"Pack:      $outFile"
"Version:   $version (code $VersionCode)"
"SHA-256:   $hash"
