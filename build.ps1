# Compile le noyau C++ (et, avec -App, fabrique l'executable autonome).
param([switch]$App)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$bin = Join-Path $root 'subveil\bin'
New-Item -ItemType Directory -Force -Path $bin | Out-Null
$exe = Join-Path $bin 'subguard.exe'

$source = Join-Path $root 'native\guard.cpp'
$hashFile = Join-Path $root 'subveil\_guard_hash.py'
$current = (Test-Path $exe) -and (Test-Path $hashFile) -and ((Get-Item $exe).LastWriteTime -gt (Get-Item $source).LastWriteTime)

if ($current) {
    Write-Output "Noyau C++ deja a jour."
} else {
    if (-not (Get-Command g++ -ErrorAction SilentlyContinue)) { throw "g++ introuvable (installe WinLibs / MinGW-w64)." }

    & g++ -std=c++20 -O2 -Wall -Wextra -Wconversion -municode -static -s `
        -fstack-protector-strong -D_FORTIFY_SOURCE=2 -D_GLIBCXX_ASSERTIONS `
        '-Wl,--dynamicbase,--nxcompat,--high-entropy-va' `
        $source -o $exe -ladvapi32
    if ($LASTEXITCODE -ne 0) { throw "Compilation C++ en echec." }

    # Empreinte verifiee par l'app avant chaque lancement du noyau.
    $hash = (Get-FileHash $exe -Algorithm SHA256).Hash.ToLower()
    [IO.File]::WriteAllText($hashFile, "SHA256 = `"$hash`"`n")
    Write-Output "subguard.exe compile ($([math]::Round((Get-Item $exe).Length/1KB)) Ko) sha256=$hash"
}

if ($App) {
    Push-Location $root
    try {
        & python -m PyInstaller --noconfirm --windowed --onedir --name SubVeil `
            --add-binary "subveil\bin\subguard.exe;subveil\bin" --collect-data certifi `
            --exclude-module PySide6.QtWebEngineCore --exclude-module PySide6.QtNetwork `
            --exclude-module PySide6.QtQml --exclude-module PySide6.QtQuick --exclude-module tkinter `
            run.py
        if ($LASTEXITCODE -ne 0) { throw "PyInstaller en echec." }
    } finally { Pop-Location }
}
