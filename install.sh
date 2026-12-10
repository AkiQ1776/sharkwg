#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Install sharkwg for the current user (~/.local). Use --uninstall to remove it.
set -e
SHARE="$HOME/.local/share/sharkwg"; BIN="$HOME/.local/bin/sharkwg"
DESK="$HOME/.local/share/applications/sharkwg.desktop"
if [ "$1" = "--uninstall" ]; then
    nmcli connection delete sharkwg >/dev/null 2>&1 || true
    rm -rf "$SHARE" "$BIN" "$DESK"
    echo "Removed. Your key and settings are still in ~/.config/sharkwg (delete it yourself if you want)."
    exit 0
fi
PY=""
for p in "$(command -v python3)" /usr/bin/python3; do
    [ -x "$p" ] && "$p" -c "import PySide6" 2>/dev/null && { PY="$p"; break; }
done
[ -n "$PY" ] || { echo "No python3 with PySide6 found. See README → Requirements."; exit 1; }
command -v nmcli >/dev/null || { echo "NetworkManager (nmcli) is required."; exit 1; }
mkdir -p "$SHARE" "$(dirname "$BIN")" "$(dirname "$DESK")"
cp "$(dirname "$0")/sharkwg.py" "$SHARE/"
printf '#!/bin/sh\nexec %s %s/sharkwg.py "$@"\n' "$PY" "$SHARE" > "$BIN"; chmod +x "$BIN"
cat > "$DESK" <<EOF
[Desktop Entry]
Type=Application
Name=sharkwg
Comment=Unofficial Surfshark WireGuard client
Exec=$BIN
Icon=network-vpn
Categories=Network;
StartupWMClass=sharkwg
EOF
echo "Installed: run 'sharkwg' or find it in your app menu."
[ -f "$HOME/.config/sharkwg/private.key" ] || echo "Next: save your Surfshark WireGuard private key to ~/.config/sharkwg/private.key (see README)."
