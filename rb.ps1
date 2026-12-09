# open-my-nac firmware build helper. Run from the repo root:
#   powershell -NoProfile -ExecutionPolicy Bypass -File rb.ps1
# Needs ESP-IDF v5.3.x installed (espressif tooling). IDF locations are
# auto-detected; override with $env:IDF_TOOLS_PATH / $env:IDF_PATH if needed.
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
if (-not (Test-Path build)) { New-Item -ItemType Directory build | Out-Null }

if (-not $env:IDF_TOOLS_PATH) {
    # real tool dirs hold a 'tools' subfolder + idf-env.json or constraints file
    $isTools = { param($d) (Test-Path (Join-Path $d 'tools')) -and
                ((Test-Path (Join-Path $d 'idf-env.json')) -or
                 (Get-ChildItem $d -Filter 'espidf.constraints*' -ErrorAction SilentlyContinue)) }
    $cands = @((Join-Path $env:USERPROFILE '.espressif'), 'C:\Espressif') +
             @(Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue |
                ForEach-Object { Join-Path $_.FullName '.espressif' })
    $env:IDF_TOOLS_PATH = ($cands | Where-Object { & $isTools $_ } | Select-Object -First 1)
    if (-not $env:IDF_TOOLS_PATH) { throw 'ESP-IDF tools not found; set $env:IDF_TOOLS_PATH' }
}
if (-not $env:IDF_PATH) {
    $idfs = @((Join-Path $env:IDF_TOOLS_PATH 'esp-idf'), 'C:\Espressif\esp-idf', 'C:\Espressif\frameworks\esp-idf')
    $env:IDF_PATH = ($idfs | Where-Object { Test-Path (Join-Path $_ 'export.ps1') } | Select-Object -First 1)
    if (-not $env:IDF_PATH) { throw 'ESP-IDF not found; set $env:IDF_PATH' }
}

# shadow any system cmake/ninja already in PATH so IDF uses its own tools
$env:Path = ((($env:Path -split ';') | Where-Object { $_ -and -not (Test-Path (Join-Path $_ 'cmake.exe') -EA SilentlyContinue) -and -not (Test-Path (Join-Path $_ 'ninja.exe') -EA SilentlyContinue) }) -join ';')
# the log lives OUTSIDE build/: set-target runs fullclean which deletes build/
$log = Join-Path $env:TEMP 'open-my-nac-build.log'
& (Join-Path $env:IDF_PATH 'export.ps1') *> $log
if (-not (Test-Path 'build\CMakeCache.txt')) { idf.py set-target esp32s3 *>> $log }
python tools\patch_tusb.py *>> $log
idf.py build *>> $log
('EXIT=' + $LASTEXITCODE) | Add-Content $log
Get-Content $log -Tail 3
