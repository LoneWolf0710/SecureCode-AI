# Build SecureCode AI completely offline Windows Desktop App (.exe + Installer)
$ErrorActionPreference = "Stop"
$root = $PSScriptRoot

# Refresh PATH in case WinLibs/Rust were just installed
$env:Path = [System.Environment]::GetEnvironmentVariable("Path", "Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path", "User")

Write-Host "==> [1/4] Building offline React frontend (local fonts & assets)..." -ForegroundColor Cyan
Push-Location "$root\frontend"
npm run build
if ($LASTEXITCODE -ne 0) { throw "Frontend build failed" }
Pop-Location

Write-Host "==> [2/4] Bundling Django + Bandit + Semgrep + Waitress via PyInstaller..." -ForegroundColor Cyan
Push-Location "$root\backend"
& "$root\.venv\Scripts\pyinstaller.exe" --noconfirm --clean build_desktop.spec
if ($LASTEXITCODE -ne 0) { throw "PyInstaller build failed" }
Pop-Location

Write-Host "==> [3/4] Staging backend bundle into src-tauri/resources/backend..." -ForegroundColor Cyan
$resBackend = "$root\src-tauri\resources\backend"
if (Test-Path $resBackend) {
    Remove-Item -Recurse -Force $resBackend
}
New-Item -ItemType Directory -Force -Path $resBackend | Out-Null
Copy-Item -Recurse -Force "$root\backend\dist\securecode-backend\*" $resBackend

Write-Host "==> [4/4] Building Tauri v2 Windows Desktop App..." -ForegroundColor Cyan
$hasWinSdk = Test-Path "C:\Program Files (x86)\Windows Kits\10\Lib"
if ($hasWinSdk) {
    if (-not (Get-Command link.exe -ErrorAction SilentlyContinue)) {
        $vcvars = Get-ChildItem "C:\Program Files*\Microsoft Visual Studio\*\*\VC\Auxiliary\Build\vcvars64.bat" -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($vcvars) {
            cmd /c "`"$($vcvars.FullName)`" >nul 2>&1 && set" | ForEach-Object {
                if ($_ -match '^([^=]+)=(.*)$') {
                    [System.Environment]::SetEnvironmentVariable($matches[1], $matches[2], "Process")
                }
            }
        }
    }
} else {
    $toolchains = (rustup toolchain list) -join "`n"
    if ($toolchains -match "x86_64-pc-windows-gnu") {
        Write-Host "    Using Rust GNU toolchain (MinGW)..." -ForegroundColor Yellow
        $env:RUSTUP_TOOLCHAIN = "stable-x86_64-pc-windows-gnu"
        $wingetLinks = Join-Path $env:LOCALAPPDATA "Microsoft\WinGet\Links"
        if (Test-Path $wingetLinks) {
            $env:Path = "$wingetLinks;$env:Path"
        }
    }
}

$cargoTargetDir = Join-Path $env:TEMP "securecode-tauri-target"
$env:CARGO_TARGET_DIR = $cargoTargetDir

Push-Location "$root\src-tauri"
& "$root\frontend\node_modules\.bin\tauri.cmd" build
if ($LASTEXITCODE -ne 0) { throw "Tauri build failed" }
Pop-Location

# Mirror built executable & installers into src-tauri/target/release for convenience
$localRelease = "$root\src-tauri\target\release"
New-Item -ItemType Directory -Force -Path $localRelease | Out-Null
Copy-Item -Force "$cargoTargetDir\release\securecode-ai.exe" "$localRelease\securecode-ai.exe"
if (Test-Path "$cargoTargetDir\release\bundle") {
    if (Test-Path "$localRelease\bundle") { Remove-Item -Recurse -Force "$localRelease\bundle" }
    Copy-Item -Recurse -Force "$cargoTargetDir\release\bundle" "$localRelease\bundle"
}
$localResBackend = "$localRelease\resources\backend"
if (Test-Path $localResBackend) { Remove-Item -Recurse -Force $localResBackend }
New-Item -ItemType Directory -Force -Path $localResBackend | Out-Null
Copy-Item -Recurse -Force "$resBackend\*" $localResBackend

Write-Host "`nBuild complete!" -ForegroundColor Green
Write-Host "Executable: $root\src-tauri\target\release\securecode-ai.exe" -ForegroundColor Cyan
Write-Host "Installers: $root\src-tauri\target\release\bundle\" -ForegroundColor Cyan
