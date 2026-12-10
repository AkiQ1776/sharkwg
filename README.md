# sharkwg

Unofficial Surfshark WireGuard client for Linux: a small Qt app and CLI that uses NetworkManager's built-in WireGuard support.

> **Not affiliated with or endorsed by Surfshark.** It uses Surfshark's public server list, which is not a documented API and may change. You need your own Surfshark subscription.

## Features

- All Surfshark locations (regular and static IP) from a single WireGuard key, no per-server `.conf` files needed
- **Live server load** for every location, so you can avoid busy servers
- **Per-location ping**, sortable by clicking the Ping or Load column (click again to flip)
- Smart location: of the 5 lowest-ping servers, picks the least loaded one
- Favorites, recents, search, tray icon
- Built-in speed test (Cloudflare)
- Your own `.conf` files (for example a dedicated IP) in `~/.config/sharkwg/configs/`
- DNS is forced through the tunnel and IPv6 is disabled on it
- No root needed: connections go through NetworkManager

## Requirements

NetworkManager, Python 3.10+, PySide6, `curl`, `ping` (iputils).

```sh
# Arch / CachyOS
sudo pacman -S --needed networkmanager pyside6 curl iputils
# Debian / Ubuntu
sudo apt install network-manager python3-pyside6.qtwidgets curl iputils-ping
# Fedora
sudo dnf install NetworkManager python3-pyside6 curl iputils
```

## Install

```sh
git clone https://github.com/AkiQ1776/sharkwg && cd sharkwg
./install.sh
```

This installs to `~/.local` (`~/.local/bin/sharkwg` plus a menu entry). Uninstall with `./install.sh --uninstall`.

## Setup

1. On [my.surfshark.com](https://my.surfshark.com/vpn/manual-setup), go to **Manual setup → Router / Other device → WireGuard** and generate a key pair.
2. Save the **private key** (shown only once) to the key file:
   ```sh
   mkdir -p ~/.config/sharkwg
   (umask 077; read -rsp "Private key: " k; echo "$k" > ~/.config/sharkwg/private.key)
   ```
3. Quit the official Surfshark app if it's running (only one tunnel at a time), then run `sharkwg`.

## CLI

```
sharkwg                 open the GUI
sharkwg up [query]      connect (city, country or code; default: smart location)
sharkwg down            disconnect
sharkwg status          connection state and public IP
sharkwg list            all locations with load
sharkwg ping            ping every location, fastest first
sharkwg speed           speed test through the current route
```

## Settings

`~/.config/sharkwg/config.json` (also available from the ⋮ menu → Edit settings):

| key | default | meaning |
|---|---|---|
| `exclude_countries` | `[]` | ISO country codes Smart location never picks, e.g. `["US"]` |
| `icmp_bypass` | `true` | Sends ping (ICMP) outside the tunnel so the Ping column shows real latency from your PC. Pings sent while connected reveal your real IP to the pinged host. Set it to `false` to keep everything in the tunnel; pings will then include the current server's latency. Applied on the next connect. |

## How it works

`sharkwg` fetches `api.surfshark.com/v4/server/clusters/{generic,static}` for server hostnames, public keys and load. It then writes a WireGuard config with your key, imports it into NetworkManager as the connection `sharkwg` and brings it up. The config file only exists for the moment of import, in `$XDG_RUNTIME_DIR`, readable only by you. Your key never leaves your machine except as part of the WireGuard handshake.

## SharkWG Plus

The `plus/` folder is the full edition: WireGuard, OpenVPN (UDP/TCP), IKEv2, MultiHop, NoBorders, kill switch, CleanWeb (encrypted ad-blocking DNS), Bypasser (split tunneling by website/IP or by app, normal or reverse), IP rotation, pause, auto-connect (startup, untrusted Wi-Fi, after a drop), a world map on the home page, shortcuts and an IP/DNS leak check.

```sh
cd plus && ./install.sh        # installs ~/.local/bin/sharkwg-plus; the root helper (kill switch, per-app bypass) is installed from Settings
```

OpenVPN, IKEv2 and NoBorders need the *service credentials* from Surfshark's manual setup page (Desktop or mobile → Credentials), entered in Settings → Service credentials. Reverse per-app split tunneling is **experimental** (website/IP reverse mode works).

## Dedicated IP

Both editions support Surfshark's Dedicated IP add-on. Download your dedicated IP's WireGuard config
(my.surfshark.com → VPN → Manual setup → WireGuard → pick your Dedicated IP location), then use
**⋮ → Add dedicated IP…** (or the "＋ Add your dedicated IP…" row at the top of the location list).
It appears under **Dedicated IP** with its country flag and map pin; from the terminal: `sharkwg-plus up dedicated`.

## Windows (beta, untested)

Download `sharkwg-lite-windows-beta.exe` or `sharkwg-plus-windows-beta.exe` from the [releases](https://github.com/AkiQ1776/sharkwg/releases). They ask for administrator rights.

- Needs **[WireGuard for Windows](https://www.wireguard.com/install/)**; OpenVPN in plus needs **[OpenVPN Community](https://openvpn.net/community-downloads/)**. IKEv2 uses Windows' built-in client.
- Kill switch is WireGuard's own "block untunneled traffic", so it can't be combined with website bypass or Allow LAN.
- Bypasser supports websites/IPs only (per-app split tunneling needs a kernel driver).
- CleanWeb uses Mullvad's ad-blocking DNS over HTTPS (Windows 11).
- Settings live in `%APPDATA%\sharkwg` / `%APPDATA%\sharkwg-plus`.

These builds are made on GitHub Actions and have not been tested on a real Windows machine yet. Bug reports welcome.

## License

GPL-3.0-or-later. Forks and modified versions have to stay open source under the same license.
