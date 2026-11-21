# installs the nX-U8/100 + nX-U16/100 IDA modules into the IDA user directory
param(
    [string]$UserDir = (Join-Path $env:APPDATA "Hex-Rays\IDA Pro"),
    [string]$SourceDir = $PSScriptRoot
)
$ErrorActionPreference = "Stop"

$procs = Join-Path $UserDir "procs"
$loaders = Join-Path $UserDir "loaders"
New-Item -ItemType Directory -Force $procs | Out-Null
New-Item -ItemType Directory -Force $loaders | Out-Null

$files = @(
    @{ src = "nxu8_core.py";   dst = $procs },
    @{ src = "nxu8_ida.py";    dst = $procs },
    @{ src = "procs\nxu8.py";  dst = $procs },
    @{ src = "procs\nxu16.py"; dst = $procs },

    @{ src = "loaders\nxu8_loader.py"; dst = $loaders }
)
foreach ($f in $files) {
    $src = Join-Path $SourceDir $f.src
    $dst = Join-Path $f.dst (Split-Path $f.src -Leaf)
    Copy-Item $src $dst -Force
    Write-Output "installed $dst"
}
Write-Output ""
Write-Output "IDA user dir: $UserDir"
Write-Output "Load a firmware with: File > Open, then pick a format:"
Write-Output "  - 'nX-U8/100 firmware'  (<= 128 KB)"
Write-Output "  - 'nX-U16/100 firmware' (>= 256 KB)"
Write-Output "Or headless: idat64 -A -p nxu16 -T`"nX-U16/100 firmware`" -S<dump.py> rom.bin"

