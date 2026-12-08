#!/bin/sh
# Install the Glassbone Control Center for one desktop user.
#
#   sudo crates/gbgui/data/install.sh <user> [path/to/gbgui]
#
# Installs /usr/local/bin/glassbone-ui, the app icon and launcher for <user>,
# and a desktop shortcut in ~<user>/Desktop.
set -eu

user="${1:?usage: install.sh <user> [gbgui binary]}"
here="$(cd "$(dirname "$0")" && pwd)"
bin="${2:-${CARGO_TARGET_DIR:-$here/../../../target}/release/gbgui}"
home="$(getent passwd "$user" | cut -d: -f6)"
[ -x "$bin" ] || { echo "install.sh: gbgui binary not found: $bin" >&2; exit 1; }
[ -n "$home" ] || { echo "install.sh: unknown user $user" >&2; exit 1; }

install -Dm755 "$bin" /usr/local/bin/glassbone-ui
install -Dm644 "$here/glassbone.svg" "$home/.local/share/icons/hicolor/scalable/apps/glassbone.svg"
install -Dm644 "$here/glassbone-ui.desktop" "$home/.local/share/applications/glassbone-ui.desktop"
install -Dm755 "$here/glassbone-ui.desktop" "$home/Desktop/Glassbone.desktop"
chown -R "$user:" "$home/.local/share/icons/hicolor" "$home/.local/share/applications/glassbone-ui.desktop" "$home/Desktop/Glassbone.desktop"
# KDE Plasma only runs desktop-folder launchers it trusts.
if command -v gio >/dev/null 2>&1; then
    runuser -u "$user" -- gio set "$home/Desktop/Glassbone.desktop" metadata::trusted true 2>/dev/null || true
fi
echo "installed /usr/local/bin/glassbone-ui and launchers for $user"
