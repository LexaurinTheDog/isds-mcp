#!/bin/sh
# Nainstaluje isds-setup do ~/.local/bin a přidá ho do nabídky aplikací (jen pro aktuálního uživatele).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
bin="$HOME/.local/bin"
apps="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
mkdir -p "$bin" "$apps"
install -m 755 "$here/isds-setup" "$bin/isds-setup"
sed "s|@BIN@|$bin/isds-setup|" "$here/isds-setup.desktop" > "$apps/isds-setup.desktop"
chmod 644 "$apps/isds-setup.desktop"
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "$apps" >/dev/null 2>&1 || true
echo "Hotovo. Průvodce najdete v nabídce aplikací jako „Datové schránky – nastavení“."
