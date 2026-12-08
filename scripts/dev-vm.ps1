<#
.SYNOPSIS
Fast Qorral sandbox iteration loop for Glassbone kernel module development.
Uses a frozen read-only Qorral base image (default: glassbone-dev) + live virtiofs
host folder share so edits on the host compile and test inside Linux Ring 0 in seconds.

Configure via environment variables:
  QORRAL_BIN       Path to qorral executable (default: qorral on PATH)
  QORRAL_HOME      Qorral library directory (optional; uses Qorral default)
  GLASSBONE_BASE   Frozen Qorral base name (default: glassbone-dev)
#>
param(
    [Parameter(Position = 0)]
    [ValidateSet("test", "shell", "stop")]
    [string]$Action = "test",
    [int]$Minutes = 15,
    [string]$SandboxId = "",
    [switch]$Window
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$Qorral = if ($env:QORRAL_BIN) { $env:QORRAL_BIN } else { "qorral" }
$Base = if ($env:GLASSBONE_BASE) { $env:GLASSBONE_BASE } else { "glassbone-dev" }
$HomeArgs = @()
if ($env:QORRAL_HOME) { $HomeArgs = @("--home", $env:QORRAL_HOME) }
$WinArgs = @()
if ($Window) { $WinArgs = @("--window") }

if ($Action -eq "stop") {
    if (-not $SandboxId) { throw "Provide -SandboxId to stop." }
    & $Qorral @HomeArgs sandbox stop $SandboxId --force
    exit $LASTEXITCODE
}

& $Qorral @HomeArgs sandbox list | Out-Null
$info = (& $Qorral @HomeArgs --json sandbox run $Base @WinArgs --network none --cpus 4 --memory 4G --minutes $Minutes --share "${RepoRoot}:rw") | ConvertFrom-Json
$id = $info.sandbox.id
Write-Host "==> Booted disposable sandbox $id from frozen base '$Base'"

try {
    Start-Sleep -Seconds 2
    & $Qorral @HomeArgs keys $id ret | Out-Null

    if ($Action -eq "test") {
        & $Qorral @HomeArgs exec $id --wait-agent 60 --timeout 120 -- /bin/bash -c '
set -euo pipefail
echo 3 > /proc/sys/vm/drop_caches 2>/dev/null || true
mkdir -p /var/glassbone
mountpoint -q /var/glassbone || mount -t virtiofs qorral /var/glassbone
cd /var/glassbone/glassbone
make clean
make all
rmmod glassbone 2>/dev/null || true
insmod kernel/glassbone.ko
./tools/gbctl/gbctl load samples/hello_drv/hello_drv.sys
./tools/gbctl/gbctl list
mountpoint -q /proc/sys/fs/binfmt_misc || mount -t binfmt_misc none /proc/sys/fs/binfmt_misc
[ -e /proc/sys/fs/binfmt_misc/glassbone_pe ] && echo -1 > /proc/sys/fs/binfmt_misc/glassbone_pe
echo ":glassbone_pe:M::MZ::/var/glassbone/glassbone/tools/gbexec/gbexec:" > /proc/sys/fs/binfmt_misc/register
chmod +x samples/hello_app/hello_nt.exe samples/hello_app/hello_win32.exe
./samples/hello_app/hello_nt.exe
./samples/hello_app/hello_win32.exe
./tools/gbctl/gbctl unload "\\Device\\GlassboneHello"
echo -1 > /proc/sys/fs/binfmt_misc/glassbone_pe
rmmod glassbone
echo "=== DMESG ==="
dmesg | grep -E "glassbone|WARNING|Call Trace|BUG:" | tail -n 35
'
        $exitCode = $LASTEXITCODE
    } else {
        Write-Host "==> Sandbox $id is ready. Run commands with: qorral exec $id -- ..."
        Write-Host "==> Press Enter to stop and discard sandbox $id..."
        Read-Host | Out-Null
        $exitCode = 0
    }
} finally {
    & $Qorral @HomeArgs sandbox stop $id --force | Out-Null
}
exit $exitCode
