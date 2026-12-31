#!/usr/bin/env bash
# Glassbone installer for Linux x86_64.
#
#   curl -fsSL https://raw.githubusercontent.com/rennerdo30/glassbone/main/install.sh | bash
#   ./install.sh [options]                  # from a git checkout
#
# Installs build dependencies, builds glassbone.ko and the Rust tools, installs
# the kernel module (DKMS when available), gbctl/gbexec/gbscmd, the Glassbone
# Control Center (glassbone-ui) and a persistent binfmt_misc handler so Windows
# .exe files run directly. Run as a normal user; sudo is used where needed.
#
# Everything is wrapped in main() so `curl | bash` works even though package
# managers would otherwise read the rest of the script from stdin.
set -euo pipefail
# dkms, modinfo and depmod are there, and Debian does not tell normal users.
PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"

readonly GB_REPO_URL="${GLASSBONE_REPO:-https://github.com/rennerdo30/glassbone.git}"
readonly GB_DEFAULT_REF="main"
readonly GB_DEFAULT_PREFIX="/usr/local"
readonly GB_DEFAULT_SRC="/opt/glassbone"
readonly GB_CONF_DIR="/etc/glassbone"
readonly GB_CONF_FILE="${GB_CONF_DIR}/install.conf"
readonly GB_BINFMT_NAME="glassbone_pe"
readonly GB_BINFMT_FILE="/etc/binfmt.d/glassbone.conf"
readonly GB_MODLOAD_FILE="/etc/modules-load.d/glassbone.conf"
readonly GB_MODPROBE_FILE="/etc/modprobe.d/glassbone.conf"
readonly GB_PROFILE_FILE="/etc/profile.d/glassbone.sh"
readonly GB_ENVD_FILE="/etc/environment.d/90-glassbone.conf"
readonly GB_SCMD_UNIT="/etc/systemd/system/gbscmd.service"
readonly GB_MODULE_UNIT="/etc/systemd/system/glassbone-module.service"
readonly GB_WINDOWS_UNIT="/etc/systemd/system/glassbone.service"
readonly BINFMT_MNT="/proc/sys/fs/binfmt_misc"
# Rust as in rust-version of Cargo.toml; the kernel module is built and tested from Linux 6.8 on.
readonly MIN_RUST_MINOR=88
readonly MIN_KERNEL_MAJOR=6
readonly MIN_KERNEL_MINOR=8
readonly RUSTUP_URL="https://sh.rustup.rs"
readonly SUDO_KEEPALIVE_SECS=50
readonly TOOLS=(gbctl gbexec gbscmd)

# ---------------------------------------------------------------- output ---
if [ -t 1 ]; then
    C_BOLD=$'\033[1m'; C_BLUE=$'\033[34m'; C_YELLOW=$'\033[33m'; C_RED=$'\033[31m'; C_GREEN=$'\033[32m'; C_OFF=$'\033[0m'
else
    C_BOLD=""; C_BLUE=""; C_YELLOW=""; C_RED=""; C_GREEN=""; C_OFF=""
fi
step() { printf '\n%s==>%s %s%s%s\n' "$C_BLUE" "$C_OFF" "$C_BOLD" "$*" "$C_OFF"; }
info() { printf '    %s\n' "$*"; }
warn() { printf '%swarning:%s %s\n' "$C_YELLOW" "$C_OFF" "$*" >&2; }
die()  { printf '%serror:%s %s\n' "$C_RED" "$C_OFF" "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

usage() {
    cat <<EOF
Glassbone installer

usage: install.sh [options]

  --prefix DIR      install prefix for binaries and launcher (default: ${GB_DEFAULT_PREFIX})
  --src DIR         where to clone the source when not run from a checkout
                    (default: ${GB_DEFAULT_SRC})
  --ref REF         git branch or tag to install (default: ${GB_DEFAULT_REF})
  --kernel KVER     build the module for this kernel (default: running kernel)
  --iso FILE        install Windows 11 from your own ISO or install.wim (takes about
                    20 GB; Windows then sets itself up at its first start)
  --edition NAME    with --iso: which one, as in 'gbctl editions FILE' (default: Pro)
  --user NAME       with --iso: the user in Windows (default: your name in Linux)
  --with-scmd       also enable the gbscmd service (lets every local user load
                    Ring-0 drivers through a 0666 socket; only on trusted machines)
  --no-deps         do not install distro packages (you provide the toolchain)
  --no-dkms         install the module for this kernel only, without DKMS
  --no-module       skip the kernel module
  --no-autoload     do not load glassbone.ko at boot
  --no-binfmt       do not register .exe files with binfmt_misc
  --no-gui          skip the Glassbone Control Center
  --no-samples      skip the sample .exe/.sys binaries
  -h, --help        show this help

Options can also be passed through curl:  curl ... | bash -s -- --iso ~/Win11.iso
EOF
}

# ------------------------------------------------------------------ state ---
PREFIX="$GB_DEFAULT_PREFIX"
SRC=""
REF="$GB_DEFAULT_REF"
KVER="$(uname -r)"
ISO=""
EDITION=""
WINDOWS_USER=""
WITH_SCMD=0
DO_DEPS=1
USE_DKMS=1
DO_MODULE=1
DO_AUTOLOAD=1
DO_BINFMT=1
DO_GUI=1
DO_SAMPLES=1
SRC_CLONED=0
OPT_LINK=0
MODULE_MODE="none"
VERSION=""
BIN_DIR=""
PM=""
SUDO=()
SUDO_KEEPALIVE_PID=""
PREV_PREFIX=""
PREV_SRC=""
PREV_SRC_CLONED=""

as_root() {
    if [ ${#SUDO[@]} -eq 0 ]; then "$@"; else "${SUDO[@]}" "$@"; fi
}

parse_args() {
    while [ $# -gt 0 ]; do
        case "$1" in
            --prefix) PREFIX="${2:?--prefix needs a directory}"; shift ;;
            --src) SRC="${2:?--src needs a directory}"; shift ;;
            --ref) REF="${2:?--ref needs a branch or tag}"; shift ;;
            --kernel) KVER="${2:?--kernel needs a kernel release}"; shift ;;
            --iso) ISO="${2:?--iso needs a file}"; shift ;;
            --edition) EDITION="${2:?--edition needs a name}"; shift ;;
            --user) WINDOWS_USER="${2:?--user needs a name}"; shift ;;
            --with-scmd) WITH_SCMD=1 ;;
            --no-deps) DO_DEPS=0 ;;
            --no-dkms) USE_DKMS=0 ;;
            --no-module) DO_MODULE=0 ;;
            --no-autoload) DO_AUTOLOAD=0 ;;
            --no-binfmt) DO_BINFMT=0 ;;
            --no-gui) DO_GUI=0 ;;
            --no-samples) DO_SAMPLES=0 ;;
            -h|--help) usage; exit 0 ;;
            *) usage >&2; die "unknown option: $1" ;;
        esac
        shift
    done
    PREFIX="${PREFIX%/}"
    if [ -n "$ISO" ]; then
        [ -f "$ISO" ] || die "ISO/WIM not found: $ISO"
        ISO="$(cd "$(dirname "$ISO")" && pwd)/$(basename "$ISO")"
    fi
}

# ----------------------------------------------------------------- checks ---
preflight() {
    step "Checking system"
    [ "$(uname -s)" = "Linux" ] || die "Glassbone runs on Linux only"
    [ "$(uname -m)" = "x86_64" ] || die "Glassbone needs an x86_64 CPU (found $(uname -m))"

    local k major minor
    for k in "$(uname -r)" "$KVER"; do
        major="${k%%.*}"
        minor="$(echo "$k" | cut -d. -f2)"
        if [ "$major" -lt "$MIN_KERNEL_MAJOR" ] || { [ "$major" -eq "$MIN_KERNEL_MAJOR" ] && [ "$minor" -lt "$MIN_KERNEL_MINOR" ]; }; then
            die "Linux ${MIN_KERNEL_MAJOR}.${MIN_KERNEL_MINOR}+ is required (found $k)"
        fi
    done
    info "kernel $(uname -r), building module for ${KVER}"

    if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_USER:-}" ] && [ "${SUDO_USER}" != root ]; then
        # Building as root would leave root-owned files in the user's tree and install Rust for root.
        die "run the installer as ${SUDO_USER} without sudo; it asks for sudo itself when needed"
    fi
    if [ "$(id -u)" -ne 0 ]; then
        have sudo || die "run as root or install sudo"
        SUDO=(sudo)
        info "using sudo for system changes"
        # `sudo -v` asks for a password unless every sudoers rule is NOPASSWD.
        sudo -n true 2>/dev/null || sudo -v || die "sudo authentication failed"
        # Keep the sudo timestamp fresh during long builds.
        ( while kill -0 "$$" 2>/dev/null; do sudo -n true 2>/dev/null; sleep "$SUDO_KEEPALIVE_SECS"; done ) </dev/null >/dev/null 2>&1 &
        SUDO_KEEPALIVE_PID=$!
        trap 'kill "$SUDO_KEEPALIVE_PID" 2>/dev/null || true' EXIT
    fi
    load_previous_install

    if have apt-get; then PM=apt
    elif have dnf; then PM=dnf
    elif have pacman; then PM=pacman
    elif have zypper; then PM=zypper
    else PM=""
    fi
    info "package manager: ${PM:-unknown}"

    if [ "$DO_MODULE" -eq 1 ] && secure_boot_enforced; then
        warn "Secure Boot / kernel lockdown is active: unsigned modules will not load."
        warn "Enroll a MOK key for DKMS signing or disable Secure Boot to use glassbone.ko."
    fi
}

# State from an earlier run, so re-runs keep ownership info and clean up
# whatever the previous options installed.
conf_get() {
    if [ -r "$GB_CONF_FILE" ]; then
        sed -n "s/^$1=//p" "$GB_CONF_FILE" | tail -n 1
    fi
}

load_previous_install() {
    PREV_PREFIX="$(conf_get PREFIX)"
    PREV_SRC="$(conf_get SRC)"
    PREV_SRC_CLONED="$(conf_get SRC_CLONED)"
    if [ -n "$PREV_PREFIX" ]; then
        info "updating an existing install (${PREV_PREFIX})"
    fi
}

have_systemd() { have systemctl && [ -d /run/systemd/system ]; }

secure_boot_enforced() {
    if have mokutil && mokutil --sb-state 2>/dev/null | grep -i "SecureBoot enabled" >/dev/null; then
        return 0
    fi
    [ -r /sys/kernel/security/lockdown ] && grep -q '\[integrity\]\|\[confidentiality\]' /sys/kernel/security/lockdown
}

# ------------------------------------------------------------ packages ---
pm_install() {
    case "$PM" in
        apt) as_root env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "$@" </dev/null ;;
        dnf) as_root dnf install -y "$@" </dev/null ;;
        pacman) as_root pacman -S --needed --noconfirm "$@" </dev/null ;;
        zypper) as_root zypper --non-interactive install --no-recommends "$@" </dev/null ;;
    esac
}

# Optional packages: try them together, then one by one so a single missing
# name (they differ between releases) does not block the rest.
pm_install_optional() {
    pm_install "$@" >/dev/null 2>&1 && return 0
    local p
    for p in "$@"; do
        pm_install "$p" >/dev/null 2>&1 || info "optional package not available: $p"
    done
}

arch_headers_pkg() {
    local owner
    owner="$(pacman -Qqo "/usr/lib/modules/${KVER}/vmlinuz" 2>/dev/null || true)"
    echo "${owner:-linux}-headers"
}

install_deps() {
    [ "$DO_DEPS" -eq 1 ] || { step "Skipping distro packages (--no-deps)"; return; }
    [ -n "$PM" ] || { warn "unknown package manager: install gcc, make, git, kernel headers and Rust yourself"; return; }
    step "Installing build dependencies (${PM})"

    local req=() opt=()
    case "$PM" in
        apt)
            as_root apt-get update -q </dev/null
            req=(build-essential git curl ca-certificates kmod)
            [ "$DO_MODULE" -eq 1 ] && req+=("linux-headers-${KVER}")
            opt=(wimtools keyutils gcc-mingw-w64-x86-64 binutils-mingw-w64-x86-64)
            [ "$DO_MODULE" -eq 1 ] && opt+=(linux-headers-amd64 linux-headers-generic)
            [ "$DO_GUI" -eq 1 ] && opt+=(libfreetype6 libxkbcommon0 libpulse0 fonts-noto-core fonts-dejavu-core pkexec policykit-1)
            ;;
        dnf)
            req=(gcc make git curl kmod elfutils-libelf-devel)
            [ "$DO_MODULE" -eq 1 ] && req+=("kernel-devel-${KVER}")
            opt=(wimlib-utils keyutils mingw64-gcc)
            [ "$DO_MODULE" -eq 1 ] && opt+=(kernel-devel)
            [ "$DO_GUI" -eq 1 ] && opt+=(freetype libxkbcommon pulseaudio-libs dejavu-sans-fonts dejavu-sans-mono-fonts polkit)
            ;;
        pacman)
            req=(base-devel git curl kmod)
            [ "$DO_MODULE" -eq 1 ] && req+=("$(arch_headers_pkg)")
            have cargo || req+=(rust)
            opt=(wimlib keyutils mingw-w64-gcc)
            [ "$DO_GUI" -eq 1 ] && opt+=(freetype2 libxkbcommon libpulse inter-font noto-fonts ttf-dejavu polkit)
            ;;
        zypper)
            req=(gcc make git curl kmod)
            [ "$DO_MODULE" -eq 1 ] && req+=("kernel-${KVER##*-}-devel")
            opt=(wimtools keyutils cross-x86_64-w64-mingw32-gcc)
            [ "$DO_GUI" -eq 1 ] && opt+=(libfreetype6 libxkbcommon0 libpulse0 dejavu-fonts noto-sans-fonts polkit)
            ;;
    esac

    # DKMS is optional: without it the module is installed for this kernel only.
    [ "$DO_MODULE" -eq 1 ] && [ "$USE_DKMS" -eq 1 ] && opt+=(dkms)

    if ! pm_install "${req[@]}"; then
        if [ "$PM" = pacman ]; then
            die "pacman failed; run 'sudo pacman -Syu' first, then re-run the installer"
        fi
        die "could not install: ${req[*]} (for a custom kernel use --no-deps and install its headers yourself)"
    fi
    pm_install_optional "${opt[@]}"
}

rust_minor() {
    # `|| true`: with no rustc yet, pipefail would otherwise abort the installer.
    { rustc --version 2>/dev/null || true; } | sed -n 's/^rustc 1\.\([0-9]*\).*/\1/p'
}

ensure_rust() {
    step "Checking Rust toolchain"
    [ -d "$HOME/.cargo/bin" ] && export PATH="$HOME/.cargo/bin:$PATH"
    local minor
    minor="$(rust_minor)"
    if have cargo && [ -n "$minor" ] && [ "$minor" -ge "$MIN_RUST_MINOR" ]; then
        info "$(rustc --version)"
        return
    fi
    if have rustup; then
        info "updating the stable toolchain with rustup"
        rustup toolchain install stable --profile minimal </dev/null
        rustup default stable </dev/null
    else
        info "installing Rust with rustup (~/.cargo; your shell profile is left unchanged)"
        curl --proto '=https' --tlsv1.2 -sSf "$RUSTUP_URL" | sh -s -- -y --profile minimal --no-modify-path
        export PATH="$HOME/.cargo/bin:$PATH"
    fi
    minor="$(rust_minor)"
    if [ -z "$minor" ] || [ "$minor" -lt "$MIN_RUST_MINOR" ]; then
        die "Rust 1.${MIN_RUST_MINOR}+ is required"
    fi
    info "$(rustc --version)"
}

# --------------------------------------------------------------- source ---
is_checkout() {
    [ -f "$1/Cargo.toml" ] && [ -f "$1/kernel/Kbuild" ] && [ -f "$1/packaging/dkms.conf" ]
}

fetch_source() {
    step "Getting the source"
    local here=""
    if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
        here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    fi
    if [ -z "$SRC" ] && [ -n "$here" ] && is_checkout "$here"; then
        SRC="$here"
        info "using this checkout: $SRC"
        [ "$REF" = "$GB_DEFAULT_REF" ] || warn "--ref is ignored when running from a checkout"
    else
        SRC="${SRC:-$GB_DEFAULT_SRC}"
        have git || die "git is required to download Glassbone"
        local managed=0
        if [ ! -L "$SRC" ] && [ "$PREV_SRC_CLONED" = "1" ] && [ "$PREV_SRC" = "$SRC" ]; then
            managed=1
        fi
        if [ -d "$SRC/.git" ] && [ "$managed" -eq 1 ]; then
            SRC_CLONED=1
            info "updating $SRC to ${REF}"
            if [ -n "$(git -C "$SRC" status --porcelain --untracked-files=no)" ]; then
                warn "$SRC has local changes; building it as is"
            else
                git -C "$SRC" fetch -q --depth 1 origin "$REF"
                git -C "$SRC" checkout -q --detach FETCH_HEAD
            fi
        elif is_checkout "$SRC"; then
            # A checkout the installer did not clone (e.g. /opt/glassbone -> ~/src/glassbone):
            # never move the user's branch; build it as it is.
            info "using existing checkout $SRC (not updated; run git pull there to update)"
        elif [ -e "$SRC" ] && [ -n "$(ls -A "$SRC" 2>/dev/null)" ]; then
            die "$SRC exists and is not a Glassbone checkout; pass --src DIR"
        else
            info "cloning ${GB_REPO_URL} (${REF}) into $SRC"
            as_root install -d -o "$(id -u)" -g "$(id -g)" "$SRC"
            git clone -q --depth 1 --branch "$REF" "$GB_REPO_URL" "$SRC"
            SRC_CLONED=1
        fi
        is_checkout "$SRC" || die "$SRC does not look like a Glassbone checkout"
    fi
    VERSION="$(sed -n 's/^version *= *"\(.*\)"/\1/p' "$SRC/Cargo.toml" | head -n 1)"
    [ -n "$VERSION" ] || die "cannot read the version from $SRC/Cargo.toml"
    info "Glassbone ${VERSION}"
}

# ---------------------------------------------------------------- build ---
# A kernel whose /lib/modules folder does not exist yet (headers only) is judged by /lib/modules.
modules_writable() {
    local modroot="/lib/modules/${KVER}"
    [ -d "$modroot" ] || modroot="/lib/modules"
    as_root test -w "$modroot"
}

uses_dkms() { [ "$USE_DKMS" -eq 1 ] && have dkms && modules_writable; }

build_all() {
    step "Building"
    local target="${CARGO_TARGET_DIR:-$SRC/target}"
    local pkgs=(-p gbctl -p gbexec -p gbscmd)
    [ "$DO_GUI" -eq 1 ] && pkgs+=(-p gbgui)
    info "Rust tools (cargo build --release)"
    (cd "$SRC" && nice cargo build --release --locked "${pkgs[@]}")
    BIN_DIR="$target/release"

    if [ "$DO_MODULE" -eq 1 ]; then
        local kdir="/lib/modules/${KVER}/build"
        # Fedora/RHEL keep headers in /usr/src/kernels when the kernel itself is not installed.
        [ -d "$kdir" ] || [ ! -d "/usr/src/kernels/${KVER}" ] || kdir="/usr/src/kernels/${KVER}"
        [ -d "$kdir" ] || die "kernel headers for ${KVER} not found at $kdir"
        if uses_dkms; then
            info "kernel module: DKMS builds it later"
        else
            info "kernel module for ${KVER}"
            nice make -C "$SRC" module KDIR="$kdir" >/dev/null
        fi
    fi

    if have x86_64-w64-mingw32-gcc; then
        info "programs for Windows (MinGW-w64)"
        nice make -C "$SRC" programs >/dev/null || die "could not build programs/clipboard"
        if [ "$DO_SAMPLES" -eq 1 ]; then
            nice make -C "$SRC" sample >/dev/null || warn "sample build failed (optional)"
        fi
    else
        warn "MinGW-w64 not found: no copy and paste between Linux and Windows, and no samples"
    fi
}

# -------------------------------------------------------------- install ---
remove_gui_files() {
    as_root rm -f "$1/bin/glassbone-ui" "$1/share/applications/glassbone-ui.desktop" \
        "$1/share/icons/hicolor/scalable/apps/glassbone.svg"
}

# Removes what an earlier install put under another prefix.
remove_prefix_files() {
    local p="$1" t
    for t in "${TOOLS[@]}" glassbone-uninstall; do
        as_root rm -f "$p/bin/$t"
    done
    remove_gui_files "$p"
    as_root rm -rf "$p/lib/glassbone" "$p/libexec/glassbone"
    info "removed the previous install from $p"
}

install_tools() {
    step "Installing tools into ${PREFIX}"
    if [ -n "$PREV_PREFIX" ] && [ "$PREV_PREFIX" != "$PREFIX" ]; then
        remove_prefix_files "$PREV_PREFIX"
    fi
    local t
    for t in "${TOOLS[@]}"; do
        as_root install -Dm755 "$BIN_DIR/$t" "$PREFIX/bin/$t"
        info "$PREFIX/bin/$t"
    done
    # Programs that run in Windows; gbctl starts them.
    as_root rm -rf "$PREFIX/libexec/glassbone"
    if [ -f "$SRC/programs/clipboard/clipboard.exe" ]; then
        as_root install -Dm755 "$SRC/programs/clipboard/clipboard.exe" "$PREFIX/libexec/glassbone/clipboard.exe"
        info "$PREFIX/libexec/glassbone/clipboard.exe"
    fi
    as_root install -Dm755 "$SRC/scripts/uninstall.sh" "$PREFIX/bin/glassbone-uninstall"
    info "$PREFIX/bin/glassbone-uninstall"

    if [ "$DO_GUI" -eq 1 ]; then
        local data="$SRC/crates/gbgui/data"
        as_root install -Dm755 "$BIN_DIR/gbgui" "$PREFIX/bin/glassbone-ui"
        as_root install -Dm644 "$data/glassbone-ui.desktop" "$PREFIX/share/applications/glassbone-ui.desktop"
        as_root install -Dm644 "$data/glassbone.svg" "$PREFIX/share/icons/hicolor/scalable/apps/glassbone.svg"
        if have update-desktop-database; then
            as_root update-desktop-database -q "$PREFIX/share/applications" 2>/dev/null || true
        fi
        if have gtk-update-icon-cache; then
            as_root gtk-update-icon-cache -q -t "$PREFIX/share/icons/hicolor" 2>/dev/null || true
        fi
        info "$PREFIX/bin/glassbone-ui (Glassbone Control Center)"
    else
        remove_gui_files "$PREFIX"
    fi

    # The Control Center looks for kernel/glassbone.ko and samples/ in /opt/glassbone.
    if [ "$SRC" != "$GB_DEFAULT_SRC" ] && [ ! -e "$GB_DEFAULT_SRC" ]; then
        if as_root ln -s "$SRC" "$GB_DEFAULT_SRC" 2>/dev/null; then
            info "$GB_DEFAULT_SRC -> $SRC"
        else
            warn "could not link $GB_DEFAULT_SRC; start glassbone-ui with GLASSBONE_ROOT=$SRC"
        fi
    fi
    # Recorded every run (not only when created) so uninstall finds the link after re-installs.
    if [ "$SRC" != "$GB_DEFAULT_SRC" ] && [ -L "$GB_DEFAULT_SRC" ] && [ "$(readlink "$GB_DEFAULT_SRC")" = "$SRC" ]; then
        OPT_LINK=1
    fi
}

dkms_remove_old() {
    local v ko removed=0
    if have dkms; then
        for v in $(dkms status -m glassbone 2>/dev/null | sed -n 's/^glassbone[,/] *\([^,:]*\).*/\1/p' | sort -u); do
            info "removing DKMS glassbone/$v"
            as_root dkms remove -m glassbone -v "$v" --all >/dev/null 2>&1 || true
        done
    fi
    # Without its copy of the source DKMS removes nothing, and calls the old module installed later.
    as_root rm -rf /usr/src/glassbone-* /var/lib/dkms/glassbone
    modules_writable || return 0
    while IFS= read -r ko; do
        as_root rm -f "$ko"
        removed=1
    done < <(find /lib/modules/*/updates /lib/modules/*/extra -name 'glassbone.ko*' 2>/dev/null)
    [ "$removed" -eq 0 ] || as_root depmod -a "$KVER"
}

# Every install mode removes the artifacts of the others, so switching between
# DKMS, --no-dkms and the immutable path never leaves a stale module that wins.
remove_module_artifacts() {
    dkms_remove_old
    if [ -f "$GB_MODULE_UNIT" ]; then
        if have_systemd; then
            as_root systemctl disable "$(basename "$GB_MODULE_UNIT")" >/dev/null 2>&1 || true
        fi
        as_root rm -f "$GB_MODULE_UNIT"
    fi
    as_root rm -rf "$PREFIX/lib/glassbone"
    as_root rm -f "$GB_MODLOAD_FILE" "$GB_MODPROBE_FILE"
}

module_loaded() { grep -q '^glassbone ' /proc/modules; }

# Immutable systems (SteamOS, Fedora Atomic, ...) mount /lib/modules read-only:
# keep the module under the prefix and insmod it at boot from a systemd unit.
install_module_immutable() {
    local ko="$PREFIX/lib/glassbone/${KVER}/glassbone.ko"
    info "/lib/modules is read-only: installing to $ko"
    as_root install -Dm644 "$SRC/kernel/glassbone.ko" "$ko"
    MODULE_MODE="insmod"
    if [ "$DO_AUTOLOAD" -eq 1 ] && have systemctl; then
        local insmod modprobe unit
        insmod="$(command -v insmod || echo /usr/bin/insmod)"
        modprobe="$(command -v modprobe || echo /usr/bin/modprobe)"
        unit="$(basename "$GB_MODULE_UNIT")"
        {
            echo "[Unit]"
            echo "Description=Load the Glassbone kernel module (glassbone.ko)"
            echo "ConditionPathExists=$PREFIX/lib/glassbone/%v/glassbone.ko"
            echo "After=local-fs.target"
            echo
            echo "[Service]"
            echo "Type=oneshot"
            echo "RemainAfterExit=yes"
            echo "ExecStartPre=-$modprobe -q dns_resolver"
            echo "ExecStart=$insmod $PREFIX/lib/glassbone/%v/glassbone.ko"
            echo
            echo "[Install]"
            echo "WantedBy=multi-user.target"
        } | as_root tee "$GB_MODULE_UNIT" >/dev/null
        if have_systemd; then
            as_root systemctl daemon-reload
        fi
        if as_root systemctl enable "$unit" >/dev/null 2>&1; then
            info "loads at boot (${unit}; re-run the installer after kernel updates)"
        else
            warn "could not enable ${unit}; load the module with: sudo insmod $ko"
        fi
    fi
}

load_module_now() {
    [ "$KVER" = "$(uname -r)" ] || return 0
    if module_loaded; then
        as_root rmmod glassbone 2>/dev/null || warn "an older glassbone.ko is in use; reboot to load the new one"
    fi
    local ok=1
    if [ "$MODULE_MODE" = "insmod" ]; then
        as_root modprobe -q dns_resolver || true
        as_root insmod "$PREFIX/lib/glassbone/${KVER}/glassbone.ko" 2>/dev/null || ok=0
    else
        as_root modprobe glassbone 2>/dev/null || ok=0
    fi
    if [ "$ok" -eq 1 ]; then
        info "glassbone.ko loaded (/dev/glassbone)"
    elif ! module_loaded; then
        warn "could not load glassbone.ko; check 'sudo dmesg | tail' (Secure Boot blocks unsigned modules)"
    fi
}

install_module() {
    [ "$DO_MODULE" -eq 1 ] || return 0
    step "Installing glassbone.ko"
    remove_module_artifacts
    if ! modules_writable; then
        install_module_immutable
    elif uses_dkms; then
        local dsrc="/usr/src/glassbone-${VERSION}"
        as_root install -d "$dsrc/kernel" "$dsrc/include"
        as_root cp "$SRC"/kernel/Kbuild "$SRC"/kernel/*.c "$SRC"/kernel/*.h "$SRC"/kernel/*.S "$dsrc/kernel/"
        as_root cp "$SRC"/include/*.h "$dsrc/include/"
        sed "s/@VERSION@/${VERSION}/" "$SRC/packaging/dkms.conf" | as_root tee "$dsrc/dkms.conf" >/dev/null
        as_root dkms add -m glassbone -v "$VERSION" >/dev/null 2>&1 || true
        info "DKMS build for ${KVER} (rebuilt automatically on kernel updates)"
        as_root dkms install -m glassbone -v "$VERSION" -k "$KVER" >/dev/null \
            || die "DKMS build failed; see /var/lib/dkms/glassbone/${VERSION}/build/make.log"
        MODULE_MODE="dkms"
    else
        [ "$USE_DKMS" -eq 1 ] && warn "dkms not found: installing for ${KVER} only (re-run after kernel updates)"
        as_root install -Dm644 "$SRC/kernel/glassbone.ko" "/lib/modules/${KVER}/extra/glassbone.ko"
        as_root depmod -a "$KVER"
        MODULE_MODE="extra"
    fi

    if [ "$DO_AUTOLOAD" -eq 1 ] && [ "$MODULE_MODE" != "insmod" ]; then
        echo glassbone | as_root tee "$GB_MODLOAD_FILE" >/dev/null
        info "loads at boot ($GB_MODLOAD_FILE)"
    fi
    load_module_now
}

remove_binfmt() {
    if [ -e "$BINFMT_MNT/$GB_BINFMT_NAME" ]; then
        echo -1 | as_root tee "$BINFMT_MNT/$GB_BINFMT_NAME" >/dev/null || true
    fi
    if [ -e "$GB_BINFMT_FILE" ]; then
        as_root rm -f "$GB_BINFMT_FILE"
        info "removed the binfmt_misc handler from an earlier install (--no-binfmt)"
    fi
}

install_binfmt() {
    if [ "$DO_BINFMT" -ne 1 ]; then
        remove_binfmt
        return 0
    fi
    step "Registering Windows .exe files with binfmt_misc"
    local gbexec="$PREFIX/bin/gbexec"
    printf ':%s:M::MZ::%s:\n' "$GB_BINFMT_NAME" "$gbexec" | as_root tee "$GB_BINFMT_FILE" >/dev/null
    info "persistent entry: $GB_BINFMT_FILE"
    if [ ! -e "$BINFMT_MNT/register" ]; then
        as_root mount -t binfmt_misc binfmt_misc "$BINFMT_MNT" 2>/dev/null || true
    fi
    if [ -e "$BINFMT_MNT/register" ]; then
        [ -e "$BINFMT_MNT/$GB_BINFMT_NAME" ] && as_root "$PREFIX/bin/gbctl" unregister-binfmt >/dev/null
        as_root "$PREFIX/bin/gbctl" register-binfmt "$gbexec" >/dev/null
        info "active now: ./program.exe runs through gbexec"
        local e others=()
        for e in "$BINFMT_MNT"/*; do
            case "$(basename "$e")" in register|status|"$GB_BINFMT_NAME") continue ;; esac
            grep -qi '^magic 4d5a' "$e" 2>/dev/null && others+=("$(basename "$e")")
        done
        if [ ${#others[@]} -gt 0 ]; then
            warn "other MZ handlers are registered too (${others[*]}, e.g. Wine); only one runs a given .exe"
        fi
    else
        warn "binfmt_misc is not available; run programs with: gbexec program.exe"
    fi
}

# Drive C: as it comes from the medium
drive_dir() { echo "$PREFIX/share/glassbone/sysroot"; }

# A Windows folder with registry hives is an installation. A service starts it: gbctl puts drive
# C: together from it and from what programs change, which is kept in /var/lib/glassbone/changes,
# and then runs the session manager of Windows. It is not enabled: Windows needs memory all the
# time that it runs, so that is for the user to decide.
install_windows_service() {
    local win="$1"
    as_root rm -f "$GB_PROFILE_FILE" "$GB_ENVD_FILE" # programs ask the kernel where Windows is
    if have_systemd; then
        sed -e "s#/usr/local/bin/gbctl#$PREFIX/bin/gbctl#g" -e "s#@WINDOWS@#$win#" -e "s#@USER@#${SUDO_USER:-$(id -un)}#" \
            "$SRC/packaging/glassbone.service" \
            | as_root tee "$GB_WINDOWS_UNIT" >/dev/null
        as_root systemctl daemon-reload
        as_root install -Dm644 "$SRC/crates/gbgui/data/glassbone.svg" "$PREFIX/share/icons/hicolor/scalable/apps/glassbone.svg"
        as_root install -d "$PREFIX/share/applications"
        sed "s#/usr/local/bin/gbctl#$PREFIX/bin/gbctl#" "$SRC/packaging/glassbone-windows.desktop" \
            | as_root tee "$PREFIX/share/applications/glassbone-windows.desktop" >/dev/null
        info "Start Windows:   gbctl open   (or 'Windows' in your app menu)"
        if ! as_root test -e /var/lib/glassbone/changes; then
            info "                 The first start takes some minutes, and Windows restarts once or twice."
        fi
        info "With Linux:      sudo systemctl enable glassbone"
    else
        info "Start Windows:   sudo gbctl start \"$win\""
    fi
}

install_windows() {
    local drive
    drive="$(drive_dir)"
    if [ -n "$ISO" ] && [ -f "$drive/Windows/System32/config/SYSTEM" ]; then
        info "Windows is in $drive already and stays as it is"
    elif [ -n "$ISO" ]; then
        step "Installing Windows from your medium"
        have wimapply || die "wimapply not found: install wimlib (wimtools / wimlib-utils) to use --iso"
        local extra=()
        [ -n "$EDITION" ] && extra+=(--edition "$EDITION")
        [ -n "$WINDOWS_USER" ] && extra+=(--user "$WINDOWS_USER")
        as_root "$PREFIX/bin/gbctl" import-iso "$ISO" "$drive" ${extra[@]+"${extra[@]}"} || die "Windows could not be installed"
    fi
    if [ -f "$drive/Windows/System32/config/SYSTEM" ]; then
        install_windows_service "$drive/Windows"
    fi
}

install_scmd() {
    if [ "$WITH_SCMD" -ne 1 ]; then
        # Turning it off on a re-run must really close the 0666 driver-loader socket.
        if [ -f "$GB_SCMD_UNIT" ]; then
            if have_systemd; then
                as_root systemctl disable --now gbscmd.service >/dev/null 2>&1 || true
            fi
            as_root rm -f "$GB_SCMD_UNIT"
            info "disabled gbscmd.service from an earlier install"
        fi
        return 0
    fi
    step "Enabling the gbscmd driver-loader service"
    have_systemd || die "--with-scmd needs a running systemd"
    warn "gbscmd lets every local user load Ring-0 drivers; use it only on a trusted machine"
    sed "s#/usr/local/bin/gbscmd#$PREFIX/bin/gbscmd#" "$SRC/packaging/gbscmd.service" \
        | as_root tee "$GB_SCMD_UNIT" >/dev/null
    as_root systemctl daemon-reload
    as_root systemctl enable --now gbscmd.service >/dev/null
    info "gbscmd.service enabled"
}

write_conf() {
    as_root install -d "$GB_CONF_DIR"
    {
        echo "# Written by the Glassbone installer; read by glassbone-uninstall."
        echo "VERSION=$VERSION"
        echo "PREFIX=$PREFIX"
        echo "SRC=$SRC"
        echo "SRC_CLONED=$SRC_CLONED"
        echo "OPT_LINK=$OPT_LINK"
        echo "MODULE_MODE=$MODULE_MODE"
        echo "KVER=$KVER"
        echo "SCMD=$WITH_SCMD"
    } | as_root tee "$GB_CONF_FILE" >/dev/null
}

summary() {
    step "${C_GREEN}Glassbone ${VERSION} is installed${C_OFF}"
    if [ "$DO_GUI" -eq 1 ]; then
        info "Control Center:  glassbone-ui   (or 'Glassbone Control Center' in your app menu)"
    fi
    info "Run a program:   ./program.exe   or   gbexec program.exe"
    info "Load a driver:   sudo gbctl load driver.sys"
    if [ ! -d "$(drive_dir)/Windows/System32" ]; then
        info "Windows itself:  re-run with --iso /path/to/Windows11.iso"
    fi
    info "Uninstall:       glassbone-uninstall"
}

main() {
    parse_args "$@"
    preflight
    install_deps
    ensure_rust
    fetch_source
    build_all
    install_tools
    install_module
    install_binfmt
    install_windows
    install_scmd
    write_conf
    summary
}

main "$@"
