# ARCA Portable Packaging Script for Windows (PowerShell)
# Builds release binaries and packages into dist/arca-portable/ with SHA256 checksums.

$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $PSScriptRoot
Set-Location $RootDir

Write-Host "==> Building Frontend Assets..." -ForegroundColor Cyan
npm --prefix apps/desktop run build
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
if (-not (Test-Path "apps\desktop\dist\index.html")) {
    throw "Missing apps\desktop\dist\index.html after frontend build."
}
npm --prefix apps/browser-ext run build
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "==> Building ARCA Release Binaries..." -ForegroundColor Cyan
cargo build --release -p vault-cli -p vault-nmh
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
cargo build --release -p arca-desktop --features custom-protocol
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$DistDir = Join-Path $RootDir "dist\arca-portable"
if (Test-Path $DistDir) {
    Remove-Item -Recurse -Force $DistDir
}
New-Item -ItemType Directory -Force -Path $DistDir | Out-Null

Write-Host "==> Staging Portable Distribution..." -ForegroundColor Cyan
Copy-Item "target\release\arca.exe" -Destination "$DistDir\arca.exe"
Copy-Item "target\release\arca-nmh.exe" -Destination "$DistDir\arca-nmh.exe"
if (Test-Path "target\release\arca-desktop.exe") {
    Copy-Item "target\release\arca-desktop.exe" -Destination "$DistDir\arca-desktop.exe"
}

Copy-Item -Recurse "apps\browser-ext\dist" -Destination "$DistDir\browser-extension"
Copy-Item "README.md" -Destination "$DistDir\README.txt"
Copy-Item "LICENSE-MIT" -Destination "$DistDir\LICENSE-MIT"
Copy-Item "LICENSE-APACHE" -Destination "$DistDir\LICENSE-APACHE"

Write-Host "==> Generating Cryptographic Checksums (SHA-256)..." -ForegroundColor Cyan
$Hashes = Get-ChildItem -File $DistDir | ForEach-Object {
    $hash = (Get-FileHash -Algorithm SHA256 $_.FullName).Hash.ToLower()
    "$hash  $($_.Name)"
}
$Hashes | Out-File -FilePath "$DistDir\SHA256SUMS.txt" -Encoding ascii

Write-Host "`n✓ Successfully packaged ARCA Portable Distribution at: $DistDir" -ForegroundColor Green
Get-Content "$DistDir\SHA256SUMS.txt"
