#!/usr/bin/env bash
# Glassbone uninstaller. Installed as `glassbone-uninstall` by install.sh.
#
#   glassbone-uninstall            remove the module, tools, launcher and config
#   glassbone-uninstall --purge    also delete the imported Windows, everything that
#                                  programs kept on drive C:, and the source clone
#                                  made by the installer
set -euo pipefail

readonly GB_CONF_FILE="/etc/glassbone/install.conf"
readonly GB_CONF_DIR="/etc/glassbone"
readonly GB_DEFAULT_PREFIX="/usr/local"
readonly GB_DEFAULT_SRC="/opt/glassbone"
readonly GB_BINFMT_NAME="glassbone_pe"
readonly BINFMT_MNT="/proc/sys/fs/binfmt_misc"
readonly GB_SYSTEM_FILES=(
    /etc/binfmt.d/glassbone.conf
    /etc/modules-load.d/glassbone.conf
    /etc/modprobe.d/glassbone.conf
    /etc/profile.d/glassbone.sh
    /etc/environment.d/90-glassbone.conf
    /etc/systemd/system/gbscmd.service
    /etc/systemd/system/glassbone-module.service
    /etc/systemd/system/glassbone.service
)
readonly GB_CHANGES_DIR="/var/lib/glassbone"

info() { printf '    %s\n' "$*"; }
warn() { printf 'warning: %s\n' "$*" >&2; }
die()  { printf 'error: %s\n' "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

SUDO=()
as_root() {
    if [ ${#SUDO[@]} -eq 0 ]; then "$@"; else "${SUDO[@]}" "$@"; fi
}

# Reads KEY=VALUE lines without sourcing (the file is root-owned, but keep it inert).
conf_get() {
    [ -r "$GB_CONF_FILE" ] || return 0
    sed -n "s/^$1=//p" "$GB_CONF_FILE" | tail -n 1
}

main() {
    local purge=0
    case "${1:-}" in
        --purge) purge=1 ;;
        "") ;;
        -h|--help) sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) die "unknown option: $1 (use --purge or --help)" ;;
    esac

    if [ "$(id -u)" -ne 0 ]; then
        have sudo || die "run as root or install sudo"
        SUDO=(sudo)
    fi

    local prefix src cloned opt_link version
    prefix="$(conf_get PREFIX)"; prefix="${prefix:-$GB_DEFAULT_PREFIX}"
    src="$(conf_get SRC)"
    cloned="$(conf_get SRC_CLONED)"
    opt_link="$(conf_get OPT_LINK)"
    version="$(conf_get VERSION)"

    echo "==> Removing Glassbone${version:+ $version}"

    local unit
    for unit in gbscmd.service glassbone.service glassbone-module.service; do
        if have systemctl && [ -f "/etc/systemd/system/$unit" ]; then
            as_root systemctl disable --now "$unit" >/dev/null 2>&1 || true
            info "disabled $unit"
        fi
    done

    if [ -e "$BINFMT_MNT/$GB_BINFMT_NAME" ]; then
        echo -1 | as_root tee "$BINFMT_MNT/$GB_BINFMT_NAME" >/dev/null || true
        info "unregistered binfmt_misc $GB_BINFMT_NAME"
    fi

    if grep -q '^glassbone ' /proc/modules; then
        if as_root rmmod glassbone 2>/dev/null; then
            info "unloaded glassbone.ko"
        else
            warn "glassbone.ko is in use; it goes away after a reboot"
        fi
    fi
    if [ -x "$prefix/bin/gbctl" ]; then
        as_root "$prefix/bin/gbctl" unmount || warn "drive C: stays until a reboot"
    fi

    if have dkms; then
        local v
        for v in $(dkms status -m glassbone 2>/dev/null | sed -n 's/^glassbone[,/] *\([^,:]*\).*/\1/p' | sort -u); do
            as_root dkms remove -m glassbone -v "$v" --all >/dev/null 2>&1 || true
            info "removed DKMS glassbone/$v"
        done
    fi
    # Also catches sources left behind by older versions or after dkms itself was removed.
    as_root rm -rf /usr/src/glassbone-*
    local ko
    for ko in /lib/modules/*/extra/glassbone.ko; do
        [ -e "$ko" ] || continue
        as_root rm -f "$ko"
        as_root depmod -a "$(basename "$(dirname "$(dirname "$ko")")")"
        info "removed $ko"
    done

    local d
    for d in "$prefix/lib/glassbone" "$prefix/libexec/glassbone"; do
        [ -d "$d" ] && as_root rm -rf "$d" && info "removed $d"
    done

    local f
    for f in gbctl gbexec gbscmd glassbone-ui; do
        [ -e "$prefix/bin/$f" ] && as_root rm -f "$prefix/bin/$f" && info "removed $prefix/bin/$f"
    done
    as_root rm -f "$prefix/share/applications/glassbone-ui.desktop" "$prefix/share/applications/glassbone-windows.desktop" \
        "$prefix/share/icons/hicolor/scalable/apps/glassbone.svg"
    for f in "${GB_SYSTEM_FILES[@]}"; do
        [ -e "$f" ] && as_root rm -f "$f" && info "removed $f"
    done
    if have systemctl; then
        as_root systemctl daemon-reload 2>/dev/null || true
    fi

    if [ "$opt_link" = "1" ] && [ -L "$GB_DEFAULT_SRC" ]; then
        as_root rm -f "$GB_DEFAULT_SRC"
        info "removed link $GB_DEFAULT_SRC"
    fi

    local sysroot="$prefix/share/glassbone"
    if [ "$purge" -eq 1 ]; then
        [ -d "$sysroot" ] && as_root rm -rf "$sysroot" && info "deleted Windows sysroot $sysroot"
        if grep -q ' /run/glassbone/c ' /proc/self/mounts; then
            warn "drive C: is still there; delete $GB_CHANGES_DIR after a reboot"
        elif [ -d "$GB_CHANGES_DIR" ]; then
            as_root rm -rf "$GB_CHANGES_DIR"
            info "deleted what programs kept on drive C: ($GB_CHANGES_DIR)"
        fi
        if [ "$cloned" = "1" ] && [ -n "$src" ] && [ -d "$src/.git" ]; then
            as_root rm -rf "$src"
            info "deleted source clone $src"
        fi
    else
        [ -d "$sysroot" ] && info "kept your imported Windows DLLs in $sysroot (use --purge to delete)"
        [ -d "$GB_CHANGES_DIR" ] && info "kept what programs changed on drive C: in $GB_CHANGES_DIR (use --purge to delete)"
        [ "$cloned" = "1" ] && [ -d "$src" ] && info "kept the source in $src (use --purge to delete)"
    fi

    as_root rm -f "$GB_CONF_FILE"
    as_root rmdir "$GB_CONF_DIR" 2>/dev/null || true
    # Remove ourselves last.
    as_root rm -f "$prefix/bin/glassbone-uninstall"
    echo "==> Glassbone removed"
}

main "$@"
