<#
.SYNOPSIS
Fast Qorral sandbox iteration loop for Glassbone kernel + Rust development.
Uses a frozen read-only Qorral base image (default: glassbone-rust) + live virtiofs
host folder share so edits on the host compile and test inside Linux Ring 0 in seconds.

Configure via environment variables:
  QORRAL_BIN       Path to qorral executable (default: qorral on PATH)
  QORRAL_HOME      Qorral library directory (optional; uses Qorral default)
  GLASSBONE_BASE   Frozen Qorral base name (default: glassbone-rust)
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
$Base = if ($env:GLASSBONE_BASE) { $env:GLASSBONE_BASE } else { "glassbone-rust" }
$HomeArgs = @()
if ($env:QORRAL_HOME) { $HomeArgs = @("--home", $env:QORRAL_HOME) }
$WinArgs = @()
if ($Window) { $WinArgs = @("--window") }

if ($Action -eq "stop") {
    if (-not $SandboxId) { throw "Provide -SandboxId to stop." }
    & $Qorral @HomeArgs sandbox stop $SandboxId
    exit $LASTEXITCODE
}

& $Qorral @HomeArgs sandbox list | Out-Null
$info = (& $Qorral @HomeArgs --json sandbox run $Base @WinArgs --network none --cpus 2 --memory 4G --minutes $Minutes --share $RepoRoot) | ConvertFrom-Json
$id = $info.sandbox.id
Write-Host "==> Booted disposable sandbox $id from frozen base '$Base'"

$exitCode = 0
try {
    Start-Sleep -Seconds 2
    & $Qorral @HomeArgs keys $id ret | Out-Null

    if ($Action -eq "test") {
        & $Qorral @HomeArgs exec $id --wait-agent 60 --timeout 180 -- /bin/bash -c '
set -euo pipefail
mkdir -p /var/glassbone
mountpoint -q /var/glassbone || mount -t virtiofs -o ro qorral /var/glassbone
work=$(mktemp -d /var/tmp/glassbone-test.XXXXXX)
cd "/var/glassbone/$1"
cp -R Cargo.toml Cargo.lock crates kernel samples Makefile include "$work/"
cd "$work"
export CARGO_TARGET_DIR=/tmp/gb-target CARGO_BUILD_JOBS=2
make -j2 module
make -C samples/hello_drv
make -C samples/hello_app
cargo test --locked --offline -p gbexec missing_servers_never_get_local_replies
cargo test --locked --offline -p gbexec d3dkmt::tests
cargo build --locked --offline --release -p gbctl -p gbexec
insmod kernel/glassbone.ko
$CARGO_TARGET_DIR/release/gbctl load samples/hello_drv/hello_drv.sys
$CARGO_TARGET_DIR/release/gbctl list
mountpoint -q /proc/sys/fs/binfmt_misc || mount -t binfmt_misc none /proc/sys/fs/binfmt_misc
$CARGO_TARGET_DIR/release/gbctl register-binfmt $CARGO_TARGET_DIR/release/gbexec
chmod +x samples/hello_app/hello_nt.exe samples/hello_app/hello_win32.exe
./samples/hello_app/hello_nt.exe
if ./samples/hello_app/hello_win32.exe > missing-image.log 2>&1; then
    echo "An imported image was accepted without Windows" >&2
    exit 1
fi
grep -F "without a Windows image" missing-image.log
$CARGO_TARGET_DIR/release/gbctl unload "\\Device\\GlassboneHello"
$CARGO_TARGET_DIR/release/gbctl unregister-binfmt
rmmod glassbone
echo "=== DMESG ==="
dmesg | grep -E "glassbone|WARNING|Call Trace|BUG:" | tail -n 30
' bash (Split-Path -Leaf $RepoRoot)
        $exitCode = $LASTEXITCODE
    } else {
        Write-Host "==> Sandbox $id is ready. Run commands with: qorral exec $id -- ..."
        Write-Host "==> Press Enter to stop and discard sandbox $id..."
        Read-Host | Out-Null
    }
} finally {
    & $Qorral @HomeArgs sandbox stop $id | Out-Null
}
exit $exitCode
