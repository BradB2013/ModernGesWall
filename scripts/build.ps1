# Run from a "x64 developer PowerShell for VS 2022" with the WDK installed.
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
if ($env:VSCMD_ARG_TGT_ARCH -ne 'x64') { throw 'Use the x64 Native Tools / x64 developer prompt' }
msbuild "$root\driver\gsw.vcxproj" /p:Configuration=Debug /p:Platform=x64
if ($LASTEXITCODE) { throw 'driver build failed' }
New-Item -ItemType Directory -Force "$root\out" | Out-Null
cl /nologo /W4 /Fo"$root\out\\" /Fe"$root\out\gswctl.exe" "$root\ctl\gswctl.c" fltlib.lib advapi32.lib user32.lib gdi32.lib wintrust.lib crypt32.lib ole32.lib uuid.lib
if ($LASTEXITCODE) { throw 'gswctl build failed' }
$sys = Get-ChildItem "$root\driver" -Recurse -Filter gsw.sys | Select-Object -First 1
Copy-Item $sys.FullName "$root\out\gsw.sys"
Write-Host "Built into $root\out"
