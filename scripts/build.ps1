param(
    [ValidateSet("debug", "release")]
    [string]$Preset = "debug"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

if (-not (Test-Path "third_party/jnet/CMakeLists.txt")) {
    Write-Host "third_party/jnet is missing; initializing submodule..."
    git submodule update --init --recursive
    if ($LASTEXITCODE -ne 0) {
        throw "git submodule update failed. Clone with --recursive or install git."
    }
}

$msys = "C:\msys64\mingw64\bin"
if ((Test-Path $msys) -and ($env:PATH -notlike "*$msys*")) {
    $env:PATH = "$msys;$env:PATH"
}

cmake --preset $Preset
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

cmake --build --preset $Preset
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

ctest --preset $Preset
exit $LASTEXITCODE
