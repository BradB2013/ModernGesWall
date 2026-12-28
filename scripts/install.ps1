# TEST VM ONLY. Run elevated. Needs: bcdedit /set testsigning on (Secure Boot off), then reboot.
$ErrorActionPreference = 'Stop'
$sys = Join-Path (Split-Path $PSScriptRoot) 'out\gsw.sys'
Copy-Item $sys "$env:SystemRoot\System32\drivers\gsw.sys" -Force
sc.exe create gsw type= filesys start= demand binPath= System32\drivers\gsw.sys depend= FltMgr group= "FSFilter Activity Monitor"
if ($LASTEXITCODE) { throw 'service creation failed' }
$k = 'HKLM:\SYSTEM\CurrentControlSet\Services\gsw\Instances'
New-Item $k -Force | Out-Null
Set-ItemProperty $k DefaultInstance 'gsw Instance'
New-Item "$k\gsw Instance" -Force | Out-Null
Set-ItemProperty "$k\gsw Instance" Altitude '370099'   # test value, not assigned by Microsoft
New-ItemProperty "$k\gsw Instance" Flags -PropertyType DWord -Value 0 -Force | Out-Null
Write-Host 'Installed. Start: fltmc load gsw    Stop: fltmc unload gsw    Remove: sc.exe delete gsw'
