#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Installs sharkwg-plus for the current user. --uninstall removes it (and the root helper, if present).
set -e
DIR=$(cd "$(dirname "$0")" && pwd)
SHARE="$HOME/.local/share/sharkwg-plus/app"
BIN="$HOME/.local/bin/sharkwg-plus"
DESK="$HOME/.local/share/applications/sharkwg-plus.desktop"

if [ "$1" = "--uninstall" ]; then
    "$BIN" down 2>/dev/null || true
    rm -rf "$SHARE" "$BIN" "$DESK" "$HOME/.config/autostart/sharkwg-plus.desktop"
    if [ -e /usr/local/libexec/sharkwg-helper ]; then
        pkexec sh -c 'nft delete table inet sharkwg 2>/dev/null; nft delete table ip sharkwg_nat 2>/dev/null;
            rm -f /usr/local/libexec/sharkwg-helper /usr/share/polkit-1/actions/io.github.sharkwg.helper.policy'
    fi
    echo "Removed. Your settings stay in ~/.config/sharkwg-plus (delete it to wipe the key)."
    exit 0
fi

PY=""
for p in "$(command -v python3)" /usr/bin/python3; do
    [ -x "$p" ] && "$p" -c 'import PySide6' 2>/dev/null && { PY=$p; break; }
done
[ -n "$PY" ] || { echo "PySide6 not found. Install it (Arch: pyside6, Debian/Ubuntu: python3-pyside6.qtwidgets)."; exit 1; }
command -v nmcli >/dev/null || { echo "NetworkManager (nmcli) is required."; exit 1; }

mkdir -p "$SHARE" "$(dirname "$BIN")" "$(dirname "$DESK")"
install -m755 "$DIR/sharkwg_plus.py" "$SHARE/sharkwg_plus.py"
install -m755 "$DIR/sharkwg-helper" "$SHARE/sharkwg-helper"
install -m644 "$DIR/io.github.sharkwg.helper.policy" "$SHARE/io.github.sharkwg.helper.policy"
printf '#!/bin/sh\nexec %s %s "$@"\n' "$PY" "$SHARE/sharkwg_plus.py" > "$BIN"; chmod 755 "$BIN"
cat > "$DESK" <<EOF
[Desktop Entry]
Type=Application
Name=SharkWG Plus
Comment=Unofficial Surfshark client (WireGuard, OpenVPN, IKEv2)
Exec=$BIN
Icon=network-vpn
Categories=Network;
EOF

KEY="$HOME/.config/sharkwg-plus/private.key"
if [ ! -s "$KEY" ]; then
    mkdir -p "$(dirname "$KEY")"
    for old in "$HOME/.config/sharkwg/private.key"; do [ -s "$old" ] && install -m600 "$old" "$KEY" && break; done
fi
[ -s "$KEY" ] || echo "Next: save your Surfshark WireGuard private key to $KEY (chmod 600)."
echo "Installed. Optional (kill switch, Invisible on LAN, app bypass): Settings → Install root helper."
