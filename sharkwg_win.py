# SPDX-License-Identifier: GPL-3.0-or-later
"""Windows backend for SharkWG (lite) and sharkwg-plus.

Replaces the Linux/NetworkManager functions of the app module with Windows equivalents:
  WireGuard  -> official WireGuard for Windows (wireguard.exe /installtunnelservice)
  OpenVPN    -> OpenVPN community client (openvpn.exe), run as a child process
  IKEv2      -> Windows' built-in IKEv2 client (Add-VpnConnection + rasdial)
  Kill switch-> WireGuard for Windows' own "block untunneled traffic" (AllowedIPs = 0.0.0.0/0)
  CleanWeb   -> blocking DNS upgraded to DNS-over-HTTPS (Windows 11 DoH)
The app must run as administrator (the .exe build requests it).

Not affiliated with or endorsed by Surfshark.
"""
import ipaddress, json, os, re, shlex, socket, subprocess, sys, time, urllib.request
from pathlib import Path

NOWIN = 0x08000000                      # CREATE_NO_WINDOW
PF = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
WG_EXE, WGCLI = PF / "WireGuard" / "wireguard.exe", PF / "WireGuard" / "wg.exe"
OVPN_EXE = PF / "OpenVPN" / "bin" / "openvpn.exe"
LAN = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"]
MULLVAD_DOH = ("194.242.2.3", "https://adblock.dns.mullvad.net/dns-query")
TRAY = [None]                           # set by the GUI; used for notifications


def run(cmd, check=False, **kw):
    r = subprocess.run(cmd, capture_output=True, text=True, creationflags=NOWIN, **kw)
    if check and r.returncode:
        raise RuntimeError((r.stderr or r.stdout).strip() or f"{cmd[0]} failed")
    return r


def ps(script, check=False):
    return run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script], check=check)


def need(path, what, url):
    if not Path(path).exists():
        raise RuntimeError(f"{what} isn't installed. Get it from {url} and try again.")


def svc_running(name):
    return "RUNNING" in run(["sc", "query", f"WireGuardTunnel${name}"]).stdout


def wg_install(name, conf_text, cfg_dir):
    need(WG_EXE, "WireGuard for Windows", "https://www.wireguard.com/install/")
    run([str(WG_EXE), "/uninstalltunnelservice", name])
    for _ in range(20):                                   # wait for the old service to go away
        if "1060" in run(["sc", "query", f"WireGuardTunnel${name}"]).stdout or \
           "does not exist" in run(["sc", "query", f"WireGuardTunnel${name}"]).stdout:
            break
        time.sleep(0.3)
    d = Path(cfg_dir) / "tunnels"; d.mkdir(parents=True, exist_ok=True)
    f = d / f"{name}.conf"
    f.write_text(conf_text)
    run(["icacls", str(f), "/inheritance:r", "/grant:r", "*S-1-5-32-544:F", "*S-1-5-18:F"])   # admins + SYSTEM only
    run([str(WG_EXE), "/installtunnelservice", str(f)], check=True)
    for _ in range(40):
        if svc_running(name):
            return
        time.sleep(0.25)
    raise RuntimeError("WireGuard tunnel didn't start (check the WireGuard app's log).")


def wg_remove(name):
    if WG_EXE.exists():
        run([str(WG_EXE), "/uninstalltunnelservice", name])


def allowed_ips(full, minus=(), only=None):
    """AllowedIPs string. full=True keeps 0.0.0.0/0 exactly (=> WireGuard's kill switch is active)."""
    if only:
        return ", ".join(only)
    if full and not minus:
        return "0.0.0.0/0"
    nets = [ipaddress.ip_network("0.0.0.0/1"), ipaddress.ip_network("128.0.0.0/1")]
    for m in minus:
        m = ipaddress.ip_network(m, strict=False)
        out = []
        for n in nets:
            if m.subnet_of(n):
                out += list(n.address_exclude(m))
            elif not n.subnet_of(m):
                out.append(n)
        nets = out
    out = ", ".join(str(n) for n in ipaddress.collapse_addresses(nets))
    return "0.0.0.0/1, 128.0.0.0/1" if out == "0.0.0.0/0" else out     # never /0 => no kill switch


def ping_ms(host, count=3):
    r = run(["ping", "-n", str(count), "-w", "1000", host])
    ms = re.findall(r"=\s*(\d+)\s*ms", r.stdout)       # last "= N ms" is the average in every locale
    return int(ms[-1]) if r.returncode == 0 and ms else None


def wifi_ssid():
    for line in run(["netsh", "wlan", "show", "interfaces"]).stdout.splitlines():
        m = re.match(r"\s*SSID\s*:\s*(.+)$", line)
        if m:
            return m.group(1).strip()
    return None


_official = [0, False]
def official_app_up():
    if time.time() - _official[0] > 10:
        r = ps("(Get-NetAdapter | Where-Object { $_.InterfaceDescription -like '*Surfshark*' -and $_.Status -eq 'Up' }).Count")
        _official[:] = [time.time(), r.stdout.strip() not in ("", "0")]
    return _official[1]


def set_doh(on):
    ip, tpl = MULLVAD_DOH
    if on:
        ps(f"Add-DnsClientDohServerAddress -ServerAddress {ip} -DohTemplate {tpl} -AllowFallbackToUdp $False -AutoUpgrade $True -ErrorAction SilentlyContinue")


def open_path(p):
    os.startfile(str(p))


def speedtest_py(lat_fn):
    base = "https://speed.cloudflare.com/"
    lat = lat_fn()
    t = time.time(); n = 0
    req = urllib.request.Request(base + "__down?bytes=25000000", headers={"User-Agent": "sharkwg/1.0"})
    with urllib.request.urlopen(req, timeout=15) as r:
        while time.time() - t < 12:
            b = r.read(1 << 16)
            if not b: break
            n += len(b)
    down = n * 8 / 1e6 / max(time.time() - t, 0.01)
    data = os.urandom(10_000_000); t = time.time()
    try:
        urllib.request.urlopen(urllib.request.Request(base + "__up", data=data, headers={"User-Agent": "sharkwg/1.0"}), timeout=15).read()
        up = len(data) * 8 / 1e6 / max(time.time() - t, 0.01)
    except Exception:
        up = 0
    return lat or 0, round(down, 1), round(up, 1)


# ====================================================================== lite
def patch_lite(g):
    IFACE = g["IFACE"]

    def is_up():
        return svc_running(IFACE)

    def connect(loc):
        if official_app_up():
            raise RuntimeError("The official Surfshark app is connected. Quit it first.")
        conf = g["build_conf"](loc).replace("AllowedIPs = 0.0.0.0/0", "AllowedIPs = 0.0.0.0/1, 128.0.0.0/1")
        wg_install(IFACE, conf, g["CFG"])
        s = g["load_state"](); s["last"] = loc["id"]
        s["recent"] = ([loc["id"]] + [r for r in s["recent"] if r != loc["id"]])[:3]
        g["save_state"](s)

    def disconnect():
        wg_remove(IFACE)

    def ping_one(loc):
        host = loc.get("host")
        if loc["kind"] in ("custom", "dedicated"):
            m = re.search(r"Endpoint\s*=\s*([^:\s]+)", Path(loc["file"]).read_text()); host = m and m.group(1)
        return ping_ms(host) if host else None

    def speedtest():
        cur = g["find"](g["fetch_locations"](), g["load_state"]().get("last", "smart")) if is_up() else None
        return speedtest_py(lambda: (ping_one(cur) if cur else None) or ping_ms("1.1.1.1", 5))

    g.update(is_up=is_up, connect=connect, disconnect=disconnect, ping_one=ping_one,
             speedtest=speedtest, official_app_up=official_app_up, open_path=open_path)


# ====================================================================== plus
def patch_plus(g):
    WG, HOP, OVPN, IKE = g["WG"], g["HOP"], g["OVPN"], g["IKE"]
    CFG, CACHE = g["CFG"], g["CACHE"]
    pidfile = CACHE / "openvpn.pid"

    def notify(title, body):
        if g["settings"]()["notifications"] and TRAY[0] is not None:
            TRAY[0].showMessage(title, body)

    def ovpn_alive():
        try:
            pid = int(pidfile.read_text())
        except Exception:
            return False
        return str(pid) in run(["tasklist", "/FI", f"PID eq {pid}", "/NH"]).stdout

    def is_up():
        s = g["session"]() or {}
        p = s.get("proto", "wireguard")
        if p == "wireguard":
            return svc_running(WG)
        if p.startswith("openvpn"):
            return ovpn_alive() and "Initialization Sequence Completed" in (CACHE / "openvpn.log").read_text(errors="ignore")
        return IKE in run(["rasdial"]).stdout

    def traffic():
        s = g["session"]() or {}
        if s.get("proto") == "wireguard" and WGCLI.exists():
            out = run([str(WGCLI), "show", WG, "transfer"]).stdout.split()
            if len(out) >= 3:
                return int(out[1]), int(out[2])
        name = {"ikev2": IKE}.get(s.get("proto"), "OpenVPN*")
        r = ps(f"Get-NetAdapterStatistics -Name '{name}' -ErrorAction SilentlyContinue | Select -First 1 | ForEach-Object {{ \"$($_.ReceivedBytes) $($_.SentBytes)\" }}")
        try:
            rx, tx = r.stdout.split(); return int(rx), int(tx)
        except Exception:
            return None

    def fw_apply(allow=(), connected=True):
        """Kill switch is WireGuard's own; here only 'Invisible on LAN' (Windows Firewall)."""
        name = "sharkwg invisible on LAN"
        run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"])
        if g["settings"]()["invisible_lan"]:
            run(["netsh", "advfirewall", "firewall", "add", "rule", f"name={name}", "dir=in", "action=block",
                 "remoteip=LocalSubnet", "enable=yes"])

    def teardown():
        for n in (WG, HOP):
            wg_remove(n)
        if ovpn_alive():
            run(["taskkill", "/F", "/PID", pidfile.read_text().strip()])
        pidfile.unlink(missing_ok=True)
        run(["rasdial", IKE, "/disconnect"])

    def up_wireguard(loc, ip, st, entry=None, entry_ip=None):
        only = st["bypass_mode"] == "only" and st["bypass_sites"]
        sites = g["bypass_ips"](st) if st["bypass_sites"] else []
        dns = st["custom_dns"] or ([MULLVAD_DOH[0]] if st["cleanweb"] else g["SURF_DNS"])
        if st["cleanweb"] and not st["custom_dns"]:
            set_doh(True)
        minus = ([] if only else sites) + (LAN if st["allow_lan"] and not st["killswitch"] else [])
        allowed = allowed_ips(st["killswitch"], minus, only=sites if only else None)
        mtu = 1280 if st["small_packets"] else (1340 if entry else None)
        if entry:
            run(["reg", "add", r"HKLM\Software\WireGuard", "/v", "MultipleSimultaneousTunnels",
                      "/t", "REG_DWORD", "/d", "1", "/f"])
            wg_install(HOP, g["wg_conf"](entry["pub"], entry_ip, f"{ip}/32", "10.14.0.2/32"), CFG)
        if loc["kind"] in ("custom", "dedicated"):
            text = Path(loc["file"]).read_text()
            text = re.sub(r"(?m)^DNS\s*=.*$", "DNS = " + ", ".join(dns), text)
        else:
            text = g["wg_conf"](loc["pub"], ip, allowed, g["ADDRESS"], None if only else dns, mtu)
        wg_install(WG, text, CFG)
        return WG

    def up_openvpn(loc, ip, st, tcp):
        need(OVPN_EXE, "OpenVPN", "https://openvpn.net/community-downloads/")
        user, pw = g["creds"]()
        t = g["ovpn_text"](loc["host"], ip, tcp, st)
        t = re.sub(r"(?m)^dev shkpovpn$", "dev tun", t) + "\nwindows-driver wintun\nblock-outside-dns\n"
        if st["cleanweb"] or st["custom_dns"]:
            t += "".join(f"dhcp-option DNS {d}\n" for d in (st["custom_dns"] or [MULLVAD_DOH[0]]))
            if not st["custom_dns"]:
                set_doh(True)
        d = CFG / "tunnels"; d.mkdir(parents=True, exist_ok=True)
        (d / "shkp.ovpn").write_text(t)
        g["_write_private"](d / "auth.txt", f"{user}\n{pw}\n")
        log = CACHE / "openvpn.log"; log.write_text("")
        p = subprocess.Popen([str(OVPN_EXE), "--config", str(d / "shkp.ovpn"), "--auth-user-pass", str(d / "auth.txt"),
                              "--log", str(log)], creationflags=NOWIN, cwd=str(d))
        pidfile.write_text(str(p.pid))
        for _ in range(60):
            if "Initialization Sequence Completed" in log.read_text(errors="ignore"):
                (d / "auth.txt").unlink(missing_ok=True); return OVPN
            if p.poll() is not None or "AUTH_FAILED" in log.read_text(errors="ignore"):
                break
            time.sleep(0.5)
        (d / "auth.txt").unlink(missing_ok=True); teardown()
        raise RuntimeError("OpenVPN didn't connect. Last log lines:\n" + "\n".join(log.read_text(errors="ignore").splitlines()[-4:]))

    def up_ikev2(loc, ip, st):
        user, pw = g["creds"]()
        if g["IKE_CA"].exists():
            ps(f"Import-Certificate -FilePath '{g['IKE_CA']}' -CertStoreLocation Cert:\\LocalMachine\\Root | Out-Null")
        ps(f"Remove-VpnConnection -Name '{IKE}' -AllUserConnection -Force -ErrorAction SilentlyContinue; "
           f"Add-VpnConnection -Name '{IKE}' -ServerAddress '{loc['host']}' -TunnelType Ikev2 -AuthenticationMethod Eap "
           f"-EncryptionLevel Required -AllUserConnection -Force", check=True)
        r = run(["rasdial", IKE, user, pw])
        if r.returncode:
            raise RuntimeError("IKEv2 failed: " + (r.stdout or r.stderr).strip().splitlines()[-1])
        return IKE

    def launch_bypassed(cmd):
        raise RuntimeError("Per-app split tunneling isn't available on Windows; use website/IP bypass.")

    def helper(*a):
        raise RuntimeError("Not needed on Windows.")

    def ping_one(loc):
        host = loc.get("host")
        if loc["kind"] in ("custom", "dedicated"):
            m = re.search(r"Endpoint\s*=\s*([^:\s]+)", Path(loc["file"]).read_text()); host = m and m.group(1)
        return ping_ms(host) if host else None

    def speedtest():
        s = g["session"]()
        cur = g["find"](g["fetch_locations"](), s["id"]) if s and is_up() else None
        return speedtest_py(lambda: (ping_one(cur) if cur else None) or ping_ms("1.1.1.1", 5))

    def run_shortcut(entry):
        target = entry.split("=", 1)[-1].strip()
        if re.match(r"^[a-z]+://", target):
            os.startfile(target)
        else:
            subprocess.Popen(shlex.split(target, posix=False), creationflags=0x00000008)   # DETACHED_PROCESS

    def set_autostart(on):
        exe = sys.executable if getattr(sys, "frozen", False) else f'"{sys.executable}" "{Path(g["__file__"]).resolve()}"'
        if on:
            run(["schtasks", "/Create", "/TN", "sharkwg-plus", "/TR", f'"{exe}" --minimized' if getattr(sys, "frozen", False)
                 else f"{exe} --minimized", "/SC", "ONLOGON", "/RL", "HIGHEST", "/F"])
        else:
            run(["schtasks", "/Delete", "/TN", "sharkwg-plus", "/F"])

    def resolve(host):
        try:
            req = urllib.request.Request(f"https://1.1.1.1/dns-query?name={host}&type=A",
                                         headers={"accept": "application/dns-json"})
            ips = [a["data"] for a in json.loads(urllib.request.urlopen(req, timeout=6).read()).get("Answer", []) if a.get("type") == 1]
            if ips:
                return ips
        except Exception:
            pass
        return sorted({a[4][0] for a in socket.getaddrinfo(host, 51820, socket.AF_INET, socket.SOCK_DGRAM)})

    g.update(resolve=resolve, notify=notify, is_up=is_up, traffic=traffic, fw_apply=fw_apply, teardown=teardown,
             up_wireguard=up_wireguard, up_openvpn=up_openvpn, up_ikev2=up_ikev2,
             launch_bypassed=launch_bypassed, helper=helper, helper_installed=lambda: True,
             official_app_up=official_app_up, ping_one=ping_one, speedtest=speedtest,
             run_shortcut=run_shortcut, set_autostart=set_autostart, wifi_ssid=wifi_ssid,
             open_path=open_path, IKEV2_READY=lambda: True, TRAY=TRAY)


def patch(g, edition):
    (patch_plus if edition == "plus" else patch_lite)(g)
