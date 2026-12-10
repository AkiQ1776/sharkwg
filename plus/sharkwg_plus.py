#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""sharkwg-plus: unofficial full-featured Surfshark client for Linux (NetworkManager + Qt).

Not affiliated with or endorsed by Surfshark.

Linux: NetworkManager + Qt. Windows: WireGuard for Windows / OpenVPN / built-in IKEv2 (sharkwg_win.py).

CLI:  sharkwg-plus                  open the GUI (--minimized to start in the tray)
      sharkwg-plus up [query]       connect (city/country/code; default: last or smart)
      sharkwg-plus up dedicated     connect to your dedicated IP (add it in the GUI: ⋮ → Add dedicated IP…)
      sharkwg-plus down             disconnect
      sharkwg-plus status           connection state and public IP
      sharkwg-plus list             locations with load
      sharkwg-plus ping             ping every location, fastest first
      sharkwg-plus speed            speed test through the current route
      sharkwg-plus bypass <cmd...>  launch a program outside the VPN (WireGuard only)
      sharkwg-plus stats            usage statistics
"""
import json, os, random, re, socket, subprocess, sys, threading, time, urllib.request, zipfile
from pathlib import Path

APP = "sharkwg-plus"
CFG = Path.home() / ".config" / APP
CACHE = Path.home() / ".cache" / APP
DATA = Path.home() / ".local" / "share" / APP
if os.name == "nt":                     # Windows: %APPDATA% / %LOCALAPPDATA%
    CFG = Path(os.environ["APPDATA"]) / APP
    CACHE = DATA = Path(os.environ["LOCALAPPDATA"]) / APP
KEYFILE = CFG / "private.key"
CREDS = CFG / "service.json"        # OpenVPN / IKEv2 service credentials
IKE_CA = CFG / "ikev2-ca.pem"
STATE = CFG / "state.json"
SETTINGS = CFG / "config.json"
CUSTOM = CFG / "configs"            # dedicated-IP / own WireGuard .conf files
DEDICATED = CFG / "dedicated"         # dedicated IP WireGuard .conf files
SESSION = CACHE / "session.json"
HISTORY = DATA / "history.jsonl"
OVPN_ZIP = CACHE / "ovpn.zip"
API = "https://api.surfshark.com/v4/server/clusters/"
OVPN_URL = "https://my.surfshark.com/vpn/api/v1/server/configurations"
IPAPI = "https://surfshark.com/api/v1/server/user"
HELPER = "/usr/local/libexec/sharkwg-helper"
WG, HOP, OVPN, IKE = "shkp", "shkphop", "shkpovpn", "shkpike"
ALL_CONS = (WG, HOP, OVPN, IKE)
MARK = 0x5357
VPNMARK, VPNTABLE = 0x5358, 51820        # reverse split tunneling (apps that use the VPN)
ADDRESS = "10.14.0.2/16"
SURF_DNS = ["162.252.172.57", "149.154.159.92"]
CLEAN_DNS = ["194.242.2.3#adblock.dns.mullvad.net"]   # Mullvad ad/tracker-blocking DNS, over TLS
# (Surfshark intercepts plain port-53 DNS inside the tunnel, so blocking DNS only works encrypted.)
LAND_URL = "https://raw.githubusercontent.com/nvkelso/natural-earth-vector/master/geojson/ne_110m_land.geojson"
ACCENT = "#02bd88"                # default; user-selectable (settings "accent")
PROTOCOLS = {"wireguard": "WireGuard", "openvpn-udp": "OpenVPN (UDP)",
             "openvpn-tcp": "OpenVPN (TCP)", "ikev2": "IKEv2"}
ACCOUNT_LINKS = {"Alert (breach alerts)": "https://my.surfshark.com/",
                 "Search (private search)": "https://search.surfshark.com/",
                 "Alternative ID": "https://my.surfshark.com/",
                 "Incogni": "https://my.surfshark.com/",
                 "Smart DNS": "https://my.surfshark.com/vpn/manual-setup",
                 "Account dashboard": "https://my.surfshark.com/"}

for d in (CFG, CACHE, DATA, CUSTOM, DEDICATED, CACHE / "flags"):
    d.mkdir(parents=True, exist_ok=True)

DEFAULT_SETTINGS = {
    "protocol": "wireguard",
    "noborders": False,            # OpenVPN TCP via Surfshark's obfuscated servers
    "multihop_entry": "",          # entry server id; empty = MultiHop off (WireGuard only)
    "small_packets": False,        # MTU 1280
    "rotating_ip": False, "rotate_minutes": 10,
    "killswitch": False, "allow_lan": True,
    "invisible_lan": False,
    "cleanweb": False, "custom_dns": [],
    "bypass_mode": "bypass",       # "bypass" = listed sites skip the VPN; "only" = only they use it
    "bypass_sites": [], "bypass_apps": [],
    "autoconnect_startup": False, "launch_at_login": False,
    "untrusted_wifi": False, "trusted_ssids": [],
    "exclude_countries": [], "icmp_bypass": True, "notifications": True, "accent": "#02bd88",
    "shortcuts": [],               # "Name = command or URL", shown after connecting
}


# ---------------------------------------------------------------- small utils
def _get(url, timeout=10):
    req = urllib.request.Request(url, headers={"User-Agent": "sharkwg/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def _json(path, default):
    try:
        return json.loads(Path(path).read_text())
    except Exception:
        return default


def _write_private(path, text):
    path = Path(path)
    path.touch(mode=0o600); path.chmod(0o600); path.write_text(text)


def _accent(v):
    return v if isinstance(v, str) and re.fullmatch(r"#[0-9a-fA-F]{6}", v) else None


def settings():
    s = dict(DEFAULT_SETTINGS)
    if SETTINGS.exists():
        s.update(_json(SETTINGS, {}))
    else:
        save_settings(s)
    return s


def save_settings(s):
    SETTINGS.write_text(json.dumps(s, indent=1))


def load_state():
    return {"favorites": [], "recent": [], "last": "smart", **_json(STATE, {})}


def save_state(s):
    STATE.write_text(json.dumps(s, indent=1))


TRAY = [None]                     # tray icon (Windows notifications)


def IKEV2_READY():
    return Path("/usr/lib/NetworkManager/VPN/nm-strongswan-service.name").exists()


def open_path(p):
    subprocess.Popen(["xdg-open", str(p)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def creds():
    c = _json(CREDS, {})
    return (c.get("user"), c.get("pass")) if c.get("user") and c.get("pass") else (None, None)


def notify(title, body):
    if settings()["notifications"]:
        subprocess.Popen(["notify-send", "-a", "sharkwg", "-i", "network-vpn", title, body],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


# ---------------------------------------------------------------- locations
def fetch_locations(refresh=False):
    cache = CACHE / "clusters.json"
    data = None
    if refresh or not cache.exists() or time.time() - cache.stat().st_mtime > 6 * 3600:
        try:
            data = {k: json.loads(_get(API + k)) for k in ("generic", "static", "obfuscated")}
            cache.write_text(json.dumps(data))
        except Exception:
            data = None
    if data is None and cache.exists():
        data = json.loads(cache.read_text())
    locs = []
    for kind, items in (data or {}).items():
        for x in items:
            if not x.get("pubKey") and kind != "obfuscated":
                continue
            locs.append({
                "id": x["connectionName"], "kind": "noborders" if kind == "obfuscated" else kind,
                "country": x["country"], "cc": x["countryCode"], "region": x["region"],
                "city": x["location"], "load": x.get("load", 0), "pub": x.get("pubKey"),
                "host": x["connectionName"], "virtual": "virtual" in x.get("tags", []),
                "flag": x.get("flagUrl"),
                "lat": (x.get("coordinates") or {}).get("latitude"),
                "lon": (x.get("coordinates") or {}).get("longitude"),
            })
    for f in sorted(CUSTOM.glob("*.conf")):
        locs.append({"id": "custom:" + f.name, "kind": "custom", "country": "My configs", "cc": "",
                     "region": "Custom", "city": f.stem, "load": 0, "file": str(f),
                     "virtual": False, "flag": None})
    for f in sorted(DEDICATED.glob("*.conf")):
        locs.append(dedicated_loc(f, locs))
    return locs


def visible(locs):
    return [l for l in locs if l["kind"] != "noborders"]


OWN = ("custom", "dedicated")       # kinds that come from a user's own .conf file


def dedicated_loc(f, locs):
    """A dedicated IP .conf. Country/city/flag/map position come from the cluster with the same host prefix."""
    import re
    m = re.search(r"Endpoint\s*=\s*\[?([^\]\s]+?)\]?:\d+", f.read_text(errors="replace"))
    host = m.group(1) if m else ""
    base = {}
    for pre in (host.split(".")[0] if not re.fullmatch(r"[\d.:]+", host) else "", f.stem.lower()):
        base = (next((l for l in locs if pre and l.get("host") and l["host"].split(".")[0] == pre), None)
                or next((l for l in locs if len(pre) >= 6 and l.get("host") and l["host"].startswith(pre[:6])), None) or {})
        if base: break
    d = {k: v for k, v in base.items() if k in ("country", "cc", "city", "flag", "lat", "lon", "coord")}
    d.setdefault("country", ""); d.setdefault("cc", ""); d.setdefault("city", f.stem)
    d.setdefault("flag", None); d.setdefault("coord", {})
    d.update(id="dedicated:" + f.name, kind="dedicated", region="Dedicated IP", load=0, file=str(f),
             virtual=False, endpoint=host)
    return d


def label(loc):
    if loc["kind"] == "dedicated":
        return "Dedicated IP – " + ", ".join(x for x in (loc["city"], loc["country"]) if x)
    if loc["kind"] in OWN:
        return f"{loc['city']} (custom)"
    s = f"{loc['country']} – {loc['city']}"
    return s + {"static": " (static IP)", "noborders": " (NoBorders)"}.get(loc["kind"], "")


def fmt_ip(r):
    if not isinstance(r, dict): return str(r)
    return f"IP {r.get('ip')} · {r.get('city')}, {r.get('countryCode')} · {r.get('isp')}" + (" · protected" if r.get("secured") else "")


def flag_path(loc):
    if not loc.get("flag"):
        return None
    p = CACHE / "flags" / f"{loc['cc']}.png"
    if not p.exists():
        try:
            p.write_bytes(_get(loc["flag"], 6))
        except Exception:
            return None
    return p


def ping_one(loc):
    host = loc.get("host")
    if loc["kind"] in OWN:
        m = re.search(r"Endpoint\s*=\s*([^:\s]+)", Path(loc["file"]).read_text())
        host = m and m.group(1)
    if not host:
        return None
    r = subprocess.run(["ping", "-n", "-q", "-c", "3", "-i", "0.2", "-W", "1", host],
                       capture_output=True, text=True)
    try:
        return round(float(r.stdout.rsplit("=", 1)[1].split("/")[1]))
    except Exception:
        return None


def ping_all(locs):
    from concurrent.futures import ThreadPoolExecutor
    locs = visible(locs)
    with ThreadPoolExecutor(40) as ex:
        res = dict(zip([l["id"] for l in locs], ex.map(ping_one, locs)))
    (CACHE / "ping.json").write_text(json.dumps({"t": time.time(), "ms": res}))
    return res


def cached_pings():
    return _json(CACHE / "ping.json", {"t": 0, "ms": {}})


def smart(locs, pings=None):
    """Of the 5 lowest-ping physical servers, the least loaded. Pings are measured if missing."""
    ex = {c.upper() for c in settings()["exclude_countries"]}
    pool = [l for l in locs if l["kind"] == "generic" and not l["virtual"] and l["cc"] not in ex]
    if pings is None:
        c = cached_pings()
        pings = c["ms"] if time.time() - c["t"] < 3600 else ping_all(locs)
    near = sorted([l for l in pool if pings.get(l["id"])], key=lambda l: pings[l["id"]])[:5]
    return min(near, key=lambda l: l["load"]) if near else (min(pool, key=lambda l: l["load"]) if pool else None)


def find(locs, query):
    if not query or query == "smart":
        return smart(locs)
    q = query.lower()
    for l in locs:
        if l["id"].lower() == q:
            return l
    hits = [l for l in visible(locs) if q in label(l).lower() or q == l["cc"].lower() or l["id"].lower().startswith(q)]
    hits.sort(key=lambda l: (l["kind"] != "generic", l["load"]))
    return hits[0] if hits else None


# ---------------------------------------------------------------- system helpers
def nm(*args, check=True, input=None):
    r = subprocess.run(["nmcli", *args], capture_output=True, text=True, input=input)
    if check and r.returncode:
        raise RuntimeError((r.stderr or r.stdout).strip())
    return r.stdout


def helper_installed():
    return Path(HELPER).exists()


def helper(*args):
    if not helper_installed():
        raise RuntimeError("This feature needs the root helper: Settings → Install helper.")
    r = subprocess.run(["pkexec", HELPER, *args], capture_output=True, text=True)
    if r.returncode:
        raise RuntimeError("helper: " + (r.stderr or r.stdout).strip())
    return r.stdout


def resolve(host):
    """IPv4 addresses for host. Uses DNS-over-HTTPS to 1.1.1.1 (allowed through the kill switch)."""
    try:
        ans = json.loads(subprocess.run(
            ["curl", "-s", "-m", "6", "-H", "accept: application/dns-json",
             f"https://1.1.1.1/dns-query?name={host}&type=A"], capture_output=True, text=True).stdout)
        ips = [a["data"] for a in ans.get("Answer", []) if a.get("type") == 1]
        if ips:
            return ips
    except Exception:
        pass
    return sorted({a[4][0] for a in socket.getaddrinfo(host, 51820, socket.AF_INET, socket.SOCK_DGRAM)})


def is_ip(s):
    return re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}(/\d{1,2})?", s) is not None


def bypass_ips(st):
    out = []
    for e in st["bypass_sites"]:
        e = e.strip().removeprefix("https://").removeprefix("http://").split("/")[0] if not is_ip(e.strip()) else e.strip()
        if not e:
            continue
        try:
            out += [e] if is_ip(e) else [ip + "/32" for ip in resolve(e)]
        except Exception:
            pass
    return out


def official_app_up():
    return Path("/sys/class/net/surfshark_tun").exists()


def active_cons():
    return set(nm("-t", "-f", "NAME", "connection", "show", "--active", check=False).split()) & set(ALL_CONS)


def session():
    return _json(SESSION, None)


def is_up():
    s = session()
    main = {"wireguard": WG, "openvpn-udp": OVPN, "openvpn-tcp": OVPN, "ikev2": IKE}.get((s or {}).get("proto"), WG)
    return main in active_cons()


def traffic():
    s = session() or {}
    iface = s.get("iface")
    try:
        base = Path("/sys/class/net") / iface / "statistics"
        return int((base / "rx_bytes").read_text()), int((base / "tx_bytes").read_text())
    except Exception:
        return None


def fw_apply(allow=(), connected=True):
    st = settings()
    reverse = st["bypass_mode"] == "only" and (st["bypass_sites"] or st["bypass_apps"])
    ks = st["killswitch"] and connected and not reverse   # in reverse mode only the listed traffic is guarded
    want = ks or st["invisible_lan"] or (st["bypass_apps"] and connected)
    flag = CACHE / "fw_on"
    if not want:
        subprocess.run(["systemctl", "--user", "-q", "stop", "sharkwgapps-anchor"], capture_output=True)
        if flag.exists() and helper_installed():
            helper("off"); flag.unlink(missing_ok=True)
        return
    anchor = ["systemctl", "--user", "-q"]
    if st["bypass_apps"] and connected:      # keeps the bypass slice alive so nft can match it
        if subprocess.run(anchor + ["is-active", "sharkwgapps-anchor"]).returncode:
            subprocess.run(["systemd-run", "--user", "-q", "--slice=sharkwgapps.slice",
                            "--unit=sharkwgapps-anchor", "sleep", "infinity"], capture_output=True)
    else:
        subprocess.run(anchor + ["stop", "sharkwgapps-anchor"], capture_output=True)
    cfg = {"killswitch": ks, "allow_lan": st["allow_lan"], "invisible_lan": st["invisible_lan"],
           "bypass_apps": bool(st["bypass_apps"]) and connected, "allow_icmp": st["icmp_bypass"],
           "app_mode": st["bypass_mode"],
           "allow": list(allow)}
    helper("fw", json.dumps(cfg)); flag.touch()


# ---------------------------------------------------------------- connection builders
def dns_for(st):
    return st["custom_dns"] or (CLEAN_DNS if st["cleanweb"] else SURF_DNS)


def wg_conf(pub, ip, allowed, address, dns=None, mtu=None, key=None):
    key = key or KEYFILE.read_text().strip()
    return ("[Interface]\n" f"Address = {address}\nPrivateKey = {key}\n"
            + (f"DNS = {', '.join(dns)}\n" if dns else "") + (f"MTU = {mtu}\n" if mtu else "")
            + f"\n[Peer]\nPublicKey = {pub}\nAllowedIPs = {allowed}\nEndpoint = {ip}:51820\nPersistentKeepalive = 25\n")


def nm_import(name, kind, text, suffix):
    run = Path(os.environ.get("XDG_RUNTIME_DIR", "/tmp")) / APP
    run.mkdir(mode=0o700, exist_ok=True)
    f = run / f"{name}{suffix}"
    _write_private(f, text)
    try:
        nm("connection", "import", "type", kind, "file", str(f))
    finally:
        f.unlink(missing_ok=True)


def nm_up(name, password=None):
    if password is None:
        return nm("connection", "up", name)
    run = Path(os.environ.get("XDG_RUNTIME_DIR", "/tmp")) / APP
    run.mkdir(mode=0o700, exist_ok=True)
    pf = run / "pw"
    _write_private(pf, f"vpn.secrets.password:{password}\n")
    try:
        return nm("connection", "up", name, "passwd-file", str(pf))
    finally:
        pf.unlink(missing_ok=True)


def dns_mods(st, full_tunnel=True):
    if not full_tunnel:
        return ["ipv4.ignore-auto-dns", "yes"]
    dot = ["connection.dns-over-tls", "yes" if st["cleanweb"] and not st["custom_dns"] else "default"]
    return dot + ["ipv4.dns", ",".join(dns_for(st)), "ipv4.ignore-auto-dns", "yes",
            "ipv4.dns-priority", "-100", "ipv4.dns-search", "~."]


def teardown():
    existing = set(nm("-t", "-f", "NAME", "connection", "show", check=False).split())
    for c in (WG, OVPN, IKE, HOP):            # inner tunnels first
        if c in existing:
            nm("connection", "down", c, check=False)
            nm("connection", "delete", c, check=False)


def up_wireguard(loc, ip, st, entry=None, entry_ip=None):
    custom = loc["kind"] in OWN
    only = st["bypass_mode"] == "only" and (st["bypass_sites"] or st["bypass_apps"])
    sites = bypass_ips(st) if st["bypass_sites"] else []
    allowed = "0.0.0.0/0"
    mtu = 1280 if st["small_packets"] else (1340 if entry else None)
    if entry:                                  # outer tunnel only carries packets to the exit server
        nm_import(HOP, "wireguard", wg_conf(entry["pub"], entry_ip, f"{ip}/32", "10.14.0.2/32"), ".conf")
        nm("connection", "modify", HOP, "connection.autoconnect", "no", "ipv6.method", "disabled",
           "wireguard.fwmark", str(MARK), "ipv4.ignore-auto-dns", "yes")
        nm_up(HOP)
    if custom:
        text = Path(loc["file"]).read_text()
        text = re.sub(r"(?m)^DNS\s*=.*$", "DNS = " + ", ".join(dns_for(st)), text)
    else:
        text = wg_conf(loc["pub"], ip, allowed, ADDRESS, dns_for(st), mtu)
    nm_import(WG, "wireguard", text, ".conf")
    mods = ["connection.autoconnect", "no", "ipv6.method", "disabled", "wireguard.fwmark", str(MARK)]
    mods += dns_mods(st, full_tunnel=not only)
    rules = []
    if only:      # reverse split: the tunnel gets its own table; only listed apps/sites are routed to it
        mods += ["wireguard.ip4-auto-default-route", "no", "ipv4.route-table", str(VPNTABLE)]
        rules.append(f"priority 30900 fwmark {VPNMARK} table {VPNTABLE}")
        rules += [f"priority 30901 to {s} table {VPNTABLE}" for s in sites]
    if not only:  # NM ignores wireguard.fwmark with its auto default route, so route bypass-marked packets explicitly
        rules.append(f"priority 30800 fwmark {MARK} table 254")
    if st["icmp_bypass"] and not only:
        rules.append("priority 31000 ipproto 1 table 254")
    if sites and not only:
        rules += [f"priority 30990 to {s} table 254" for s in sites]
    mods += ["ipv4.routing-rules", ", ".join(rules)]
    nm("connection", "modify", WG, *mods)
    nm_up(WG)
    return WG


def ovpn_text(host, ip, tcp, st):
    if not OVPN_ZIP.exists() or time.time() - OVPN_ZIP.stat().st_mtime > 7 * 86400:
        try:
            OVPN_ZIP.write_bytes(_get(OVPN_URL, 30))
        except Exception:
            if not OVPN_ZIP.exists():
                raise RuntimeError("Couldn't download Surfshark's OpenVPN configs.")
    proto = "tcp" if tcp else "udp"
    with zipfile.ZipFile(OVPN_ZIP) as z:
        names = z.namelist()
        name = f"{host}_{proto}.ovpn"
        if name not in names:                  # NoBorders servers reuse a regular config template
            name = next(n for n in names if n.endswith(f"_{proto}.ovpn"))
        t = z.read(name).decode()
    port = "1443" if tcp else "1194"
    t = re.sub(r"(?m)^remote .*$", f"remote {ip} {port}", t)
    t = re.sub(r"(?m)^(remote-random|dev .*)$", "", t)
    t = "dev shkpovpn\ndev-type tun\n" + t
    if st["small_packets"]:
        t = re.sub(r"(?m)^tun-mtu .*$", "tun-mtu 1280", t)
        t = re.sub(r"(?m)^mssfix .*$", "mssfix 1200", t)
    return t


def up_openvpn(loc, ip, st, tcp):
    user, pw = creds()
    if not user:
        raise RuntimeError("OpenVPN needs your service credentials: Settings → Service credentials.")
    nm_import(OVPN, "openvpn", ovpn_text(loc["host"], ip, tcp, st), ".ovpn")
    nm("connection", "modify", OVPN, "connection.autoconnect", "no", "ipv6.method", "disabled",
       "vpn.user-name", user, "+vpn.data", "password-flags=0", *dns_mods(st))
    nm_up(OVPN, pw)
    return OVPN


def up_ikev2(loc, ip, st):
    user, pw = creds()
    if not user:
        raise RuntimeError("IKEv2 needs your service credentials: Settings → Service credentials.")
    if not Path("/usr/lib/NetworkManager/VPN/nm-strongswan-service.name").exists():
        raise RuntimeError("IKEv2 support isn't installed: Settings → Install IKEv2 support.")
    data = f"address={loc['host']},method=eap,user={user},virtual=yes,encap=yes,ipcomp=no,password-flags=0"
    if IKE_CA.exists():
        data += f",certificate={IKE_CA}"
    nm("connection", "add", "type", "vpn", "con-name", IKE, "vpn-type", "strongswan",
       "vpn.data", data, "connection.autoconnect", "no", "ipv6.method", "disabled", *dns_mods(st))
    nm_up(IKE, pw)
    return None


def connect(loc, avoid_ip=None):
    if official_app_up():
        raise RuntimeError("The official Surfshark app is connected. Quit it first.")
    st = settings()
    locs = fetch_locations()
    proto = st["protocol"]
    target = loc
    if st["noborders"] and loc["kind"] not in OWN:
        nb = [l for l in locs if l["kind"] == "noborders"]
        same = [l for l in nb if l["cc"] == loc["cc"]]
        target = (same or sorted(nb, key=lambda l: l["load"]))[0]
        proto = "openvpn-tcp"
    if loc["kind"] in OWN:
        proto = "wireguard"
    entry = find(locs, st["multihop_entry"]) if st["multihop_entry"] and proto == "wireguard" and loc["kind"] not in OWN else None
    if entry and entry["id"] == loc["id"]:
        entry = None
    if loc["kind"] in OWN:
        m = re.search(r"Endpoint\s*=\s*([^:\s]+)", Path(loc["file"]).read_text())
        ips = [m.group(1)] if m and is_ip(m.group(1)) else (resolve(m.group(1)) if m else [])
    else:
        ips = resolve(target["host"])
    if not ips:
        raise RuntimeError(f"Couldn't resolve {target.get('host')}")
    choices = [i for i in ips if i != avoid_ip] or ips
    ip = random.choice(choices)
    entry_ip = random.choice(resolve(entry["host"])) if entry else None
    allow = [ip + "/32"] + ([entry_ip + "/32"] if entry_ip else [])
    if st["bypass_mode"] == "bypass":
        allow += bypass_ips(st)
    if proto == "ikev2":
        allow += [i + "/32" for i in ips]
    if proto != "wireguard" and not creds()[0]:
        raise RuntimeError(("NoBorders" if st["noborders"] else PROTOCOLS[proto]) +
                           " needs your service credentials: Settings → Service credentials.")
    if proto == "ikev2" and not IKEV2_READY():
        raise RuntimeError("IKEv2 support isn't installed: Settings → Install IKEv2 support.")
    prev = session()
    if prev:
        log_session(prev)
    teardown()
    fw_apply(allow, connected=True)            # kill switch is armed before the tunnel comes up
    if proto == "wireguard":
        iface = up_wireguard(loc, ip, st, entry, entry_ip)
    elif proto.startswith("openvpn"):
        iface = up_openvpn(target, ip, st, tcp=proto == "openvpn-tcp")
    else:
        iface = up_ikev2(target, ip, st)
    SESSION.write_text(json.dumps({"id": loc["id"], "label": label(loc), "proto": proto, "iface": iface,
                                   "ip": ip, "start": time.time(), "hop": entry and label(entry),
                                   "noborders": target is not loc}))
    s = load_state()
    s["last"] = loc["id"]
    s["recent"] = ([loc["id"]] + [r for r in s["recent"] if r != loc["id"]])[:4]
    save_state(s)


def log_session(s):
    t = traffic() or (0, 0)
    with HISTORY.open("a") as f:
        f.write(json.dumps({"id": s["id"], "label": s["label"], "proto": s["proto"],
                            "start": s["start"], "end": time.time(), "rx": t[0], "tx": t[1]}) + "\n")


def disconnect():
    s = session()
    if s:
        log_session(s)
    teardown()
    SESSION.unlink(missing_ok=True)
    fw_apply(connected=False)


def launch_bypassed(cmd):
    """Start cmd in the apps cgroup: outside the VPN (bypass mode) or through it (reverse mode)."""
    import shlex
    subprocess.Popen(["systemd-run", "--user", "--scope", "--collect", "--slice=sharkwgapps.slice",
                      "--", *shlex.split(cmd)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     start_new_session=True)


def stats_summary():
    rows = [json.loads(l) for l in HISTORY.read_text().splitlines()] if HISTORY.exists() else []
    now = time.time()
    def agg(since):
        rs = [r for r in rows if r["end"] >= since]
        return (sum(r["end"] - r["start"] for r in rs), sum(r["rx"] for r in rs), sum(r["tx"] for r in rs), len(rs))
    by = {}
    for r in rows:
        by[r["label"]] = by.get(r["label"], 0) + r["end"] - r["start"]
    return {"today": agg(now - now % 86400 + time.timezone), "week": agg(now - 7 * 86400), "all": agg(0),
            "top": sorted(by.items(), key=lambda kv: -kv[1])[:5]}


def human(n):
    for u in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.0f} {u}" if u == "B" else f"{n:.1f} {u}"
        n /= 1024
    return f"{n:.1f} PB"


def hms(sec):
    sec = int(sec)
    return f"{sec // 3600}h {sec % 3600 // 60:02d}m" if sec >= 3600 else f"{sec // 60}m {sec % 60:02d}s"


def public_ip():
    try:
        return json.loads(_get(IPAPI, 6))
    except Exception:
        return None


def speedtest():
    """(ping ms to the VPN server, down Mbps, up Mbps); throughput via Cloudflare."""
    base = "https://speed.cloudflare.com/"
    s = session()
    cur = find(fetch_locations(), s["id"]) if s and is_up() else None
    lat = ping_one(cur) if cur else None
    if lat is None:
        r = subprocess.run(["ping", "-n", "-q", "-c", "5", "-i", "0.2", "-W", "1", "1.1.1.1"], capture_output=True, text=True)
        lat = round(float(r.stdout.rsplit("=", 1)[1].split("/")[1])) if "=" in r.stdout else 0
    r = subprocess.run(["curl", "-s", "-o", "/dev/null", "-A", "sharkwg/1.0", "--max-time", "12",
                        "-w", "%{speed_download}", base + "__down?bytes=25000000"], capture_output=True, text=True)
    down = float(r.stdout or 0) * 8 / 1e6
    up = subprocess.run(["sh", "-c", "head -c 25000000 /dev/urandom | curl -s -o /dev/null -A sharkwg/1.0 "
                         "--max-time 12 -w '%{speed_upload}' --data-binary @- " + base + "__up"],
                        capture_output=True, text=True).stdout
    return lat, round(down, 1), round(float(up or 0) * 8 / 1e6, 1)


def load_land():
    """Natural Earth 110m land polygons (public domain), cached. Returns a list of [(lon, lat), ...] rings."""
    f = CACHE / "land.geojson"
    if not f.exists():
        f.write_bytes(_get(LAND_URL, 20))
    rings = []
    for feat in json.loads(f.read_text())["features"]:
        g = feat["geometry"]
        polys = [g["coordinates"]] if g["type"] == "Polygon" else g["coordinates"]
        rings += [p[0] for p in polys if max(pt[1] for pt in p[0]) > -55]   # skip Antarctica
    return rings


def run_shortcut(entry):
    import shlex
    target = entry.split("=", 1)[-1].strip()
    cmd = ["xdg-open", target] if re.match(r"^[a-z]+://", target) else shlex.split(target)
    subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)


def leak_check():
    """Public IP as Surfshark sees it + the DNS resolver websites see (whoami.akamai.net)."""
    ipi = public_ip() or {}
    try:
        res = socket.gethostbyname("whoami.akamai.net")
    except Exception:
        res = None
    org = None
    if res:
        try:
            org = json.loads(_get(f"https://ipinfo.io/{res}/json", 6)).get("org")
        except Exception:
            pass
    home = _json(CACHE / "home_isp.json", {})
    if not is_up() and ipi.get("isp"):
        home = {"isp": ipi["isp"], "dns": org}
        (CACHE / "home_isp.json").write_text(json.dumps(home))
    leak = bool(is_up() and home.get("dns") and org == home["dns"])
    return {"ip": ipi.get("ip"), "where": f"{ipi.get('city')}, {ipi.get('country')}", "isp": ipi.get("isp"),
            "secured": ipi.get("secured"), "dns": res, "dns_org": org, "leak": leak}


def set_autostart(on):
    f = Path.home() / ".config" / "autostart" / f"{APP}.desktop"
    if on:
        f.parent.mkdir(parents=True, exist_ok=True)
        exe = Path.home() / ".local" / "bin" / APP
        f.write_text(f"[Desktop Entry]\nType=Application\nName=sharkwg plus\nExec={exe} --minimized\n"
                     "Icon=network-vpn\nX-GNOME-Autostart-enabled=true\n")
    else:
        f.unlink(missing_ok=True)


def wifi_ssid():
    for line in nm("-t", "-f", "ACTIVE,SSID", "device", "wifi", check=False).splitlines():
        if line.startswith("yes:"):
            return line[4:]
    return None


# ---------------------------------------------------------------- CLI
def cli(argv):
    cmd = argv[0]
    if cmd == "list":
        for l in sorted(visible(fetch_locations()), key=label):
            print(f"{l['id']:40} {label(l):45} load {l['load']}")
    elif cmd == "up":
        locs = fetch_locations()
        l = find(locs, " ".join(argv[1:]) or load_state().get("last", "smart"))
        if not l:
            sys.exit("No matching location")
        print("Connecting to", label(l), f"[{PROTOCOLS[settings()['protocol']]}]"); connect(l)
        time.sleep(3); print(public_ip())
    elif cmd == "down":
        disconnect(); print("Disconnected")
    elif cmd == "status":
        s = session()
        print(("connected: " + s["label"] + f" [{s['proto']}]") if s and is_up() else "disconnected", "·", fmt_ip(public_ip()))
    elif cmd == "ping":
        locs = fetch_locations(); ms = ping_all(locs)
        for l in sorted(visible(locs), key=lambda l: ms.get(l["id"]) or 9999):
            print(f"{str(ms.get(l['id']) or '-'):>5} ms  load {l['load']:>3}%  {label(l)}")
    elif cmd == "speed":
        p, d, u = speedtest(); print(f"ping {p} ms  down {d} Mbps  up {u} Mbps")
    elif cmd == "bypass" and len(argv) > 1:
        import shlex
        launch_bypassed(shlex.join(argv[1:]))
        print("Launched " + ("through" if settings()["bypass_mode"] == "only" else "outside") + " the VPN")
    elif cmd == "stats":
        s = stats_summary()
        for k in ("today", "week", "all"):
            t, rx, tx, n = s[k]
            print(f"{k:6} {hms(t):>10}  ↓ {human(rx):>9}  ↑ {human(tx):>9}  {n} sessions")
        for name, t in s["top"]:
            print(f"  {hms(t):>10}  {name}")
    else:
        print(__doc__)
        if cmd not in ("help", "-h", "--help"): sys.exit(f"unknown command: {cmd}")


# ---------------------------------------------------------------- GUI
def single_instance(app, edition):
    """One sharkwg window at a time (lite OR plus). A second launch of the same edition raises the
    running window; launching the other edition is refused. Returns the server, or None if we must exit."""
    from PySide6.QtNetwork import QLocalServer, QLocalSocket
    from PySide6.QtWidgets import QMessageBox
    if os.name == "nt":
        name = f"sharkwg-gui-{os.environ.get('USERNAME', '')}"
    else:                                                # absolute path: independent of $TMPDIR
        name = os.path.join(os.environ.get("XDG_RUNTIME_DIR") or "/tmp", f"sharkwg-gui-{os.getuid()}")
    s = QLocalSocket(); s.connectToServer(name)
    if s.waitForConnected(500):
        s.write(b"show\n"); s.flush(); s.waitForReadyRead(1000)
        other = bytes(s.readAll()).decode().strip()
        s.disconnectFromServer()
        if other and other != edition:
            QMessageBox.warning(None, "sharkwg", f"sharkwg {other} is already running.\n"
                                f"Quit it from its tray icon before opening sharkwg {edition}.")
        return None
    QLocalServer.removeServer(name)                     # stale socket from a crash
    srv = QLocalServer(app); srv.listen(name)
    return srv


def serve_instance(srv, edition, win):
    def conn():
        c = srv.nextPendingConnection()
        c.write(edition.encode() + b"\n"); c.flush()
        win.showNormal(); win.raise_(); win.activateWindow()
        c.disconnected.connect(c.deleteLater)
    srv.newConnection.connect(conn)


def gui(minimized=False):
    global ACCENT
    ACCENT = _accent(settings().get("accent")) or ACCENT
    from PySide6.QtCore import Qt, QObject, Signal, QTimer, QSize
    from PySide6.QtGui import QIcon, QPixmap, QPainter, QColor, QAction, QFont, QDesktopServices
    from PySide6.QtCore import QUrl
    from PySide6.QtWidgets import (QApplication, QWidget, QVBoxLayout, QHBoxLayout, QPushButton, QLabel,
        QStackedWidget, QLineEdit, QTreeWidget, QTreeWidgetItem, QSystemTrayIcon, QMenu, QMessageBox,
        QHeaderView, QScrollArea, QCheckBox, QComboBox, QSpinBox, QPlainTextEdit, QFormLayout, QGroupBox,
        QFileDialog, QInputDialog, QGraphicsView, QGraphicsScene, QGraphicsEllipseItem, QGraphicsItem, QToolTip)
    from PySide6.QtGui import QPainterPath, QPolygonF, QPen, QBrush
    from PySide6.QtCore import QPointF

    class Bus(QObject):
        done = Signal(str, object)

    def dot_icon(color):
        pm = QPixmap(64, 64); pm.fill(Qt.transparent)
        p = QPainter(pm); p.setRenderHint(QPainter.Antialiasing)
        p.setBrush(QColor(color)); p.setPen(Qt.NoPen); p.drawEllipse(6, 6, 52, 52)
        p.setPen(QColor("white")); f = QFont(); f.setPixelSize(30); f.setBold(True); p.setFont(f)
        p.drawText(pm.rect(), Qt.AlignCenter, "S"); p.end()
        return QIcon(pm)

    def make_css():
        return f"""
    QWidget {{ background:#14161a; color:#e6e6e6; font-size:13px; }}
    QPushButton#power {{ border-radius:85px; font-size:64px; color:white; }}
    QPushButton#loc {{ background:#1f2228; border:1px solid #2c3038; border-radius:10px; padding:12px; }}
    QPushButton#loc:hover, QPushButton#chip:hover {{ border-color:{ACCENT}; }}
    QPushButton#chip {{ background:#1f2228; border:1px solid #2c3038; border-radius:14px; padding:6px 12px; }}
    QPushButton#chip:disabled {{ color:#666; }}
    QPushButton#flat {{ background:transparent; border:none; font-size:18px; padding:4px 8px; }}
    QLineEdit, QPlainTextEdit, QComboBox, QSpinBox {{ background:#1f2228; border:1px solid #2c3038; border-radius:6px; padding:5px; }}
    QLineEdit:focus, QPlainTextEdit:focus {{ border-color:{ACCENT}; }}
    QGroupBox {{ border:1px solid #2c3038; border-radius:8px; margin-top:14px; padding:10px 8px 8px 8px; }}
    QGroupBox::title {{ subcontrol-origin: margin; left:10px; color:{ACCENT}; }}
    QCheckBox::indicator:checked {{ background:{ACCENT}; border:1px solid {ACCENT}; border-radius:3px; }}
    QCheckBox::indicator:unchecked {{ border:1px solid #555; border-radius:3px; }}
    QTreeWidget {{ background:#14161a; border:none; }}
    QTreeWidget::item {{ padding:5px; }}
    QTreeWidget::item:selected {{ background:#22352f; }}
    QHeaderView::section {{ background:#1f2228; border:none; padding:5px; }}
    QLabel#status {{ font-size:22px; font-weight:600; }}
    QLabel#sub {{ color:#9aa0a6; }}
    QMenu {{ background:#1f2228; border:1px solid #2c3038; }}
    QMenu::item:selected {{ background:#22352f; }}
    """
    CSS = make_css()

    def sub(text=""):
        l = QLabel(text, objectName="sub"); l.setWordWrap(True); return l

    def load_color(load):
        return QColor(ACCENT if load < 40 else "#d9a400" if load < 70 else "#c0504d")

    class MapView(QGraphicsView):
        """Equirectangular world map; one dot per city, click to connect."""
        K = 4

        def __init__(self, owner):
            super().__init__(); self.owner = owner; self.press = None; self.zoomed = False
            self.setScene(QGraphicsScene(self)); self.setRenderHint(QPainter.Antialiasing)
            self.setDragMode(QGraphicsView.ScrollHandDrag)
            self.setTransformationAnchor(QGraphicsView.AnchorUnderMouse)
            self.setBackgroundBrush(QColor("#0f1115")); self.setStyleSheet("border:none; background:#0f1115")
            self.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff); self.setVerticalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
            self.land = None; self.setMouseTracking(True); self.setMinimumHeight(150)

        def mouseMoveEvent(self, e):
            super().mouseMoveEvent(e)
            if e.buttons(): return
            it = self.itemAt(e.position().toPoint())
            if it and it.data(0):
                QToolTip.showText(e.globalPosition().toPoint(), it.data(1), self)
            else:
                QToolTip.hideText()

        def draw(self, locs, pings, current):
            K = self.K; sc = self.scene(); sc.clear()
            if self.land is None: self.land = load_land()
            path = QPainterPath()
            for ring in self.land:
                path.addPolygon(QPolygonF([QPointF(x * K, -y * K) for x, y in ring])); path.closeSubpath()
            sc.addPath(path, QPen(QColor("#3a3f47"), 0), QBrush(QColor("#22262d")))
            cities = {}
            for l in visible(locs):
                if l.get("lat") is None: continue
                key = (l["cc"], l["city"]); cur = cities.get(key)
                if not cur or (l["kind"] == "generic" and cur["kind"] != "generic"): cities[key] = l
            favs = set(self.owner.state.get("favorites", []))
            for l in sorted(cities.values(), key=lambda l: l["id"] == current):
                ms = pings.get(l["id"]); r = 7 if l["id"] == current else 5
                d = QGraphicsEllipseItem(-r, -r, 2 * r, 2 * r); d.setPos(l["lon"] * K, -l["lat"] * K)
                d.setFlag(QGraphicsItem.ItemIgnoresTransformations); d.setBrush(load_color(l["load"]))
                d.setPen(QPen(QColor("white" if l["id"] == current else "#0f1115"), 2 if l["id"] == current else 1))
                d.setData(1, f"{'★ ' if l['id'] in favs else ''}{label(l)}\nPing: {f'{ms} ms' if ms else '–'} · Load: {l['load']}%"
                             + ("\n(connected)" if l["id"] == current else ""))
                d.setData(0, l["id"]); d.setCursor(Qt.PointingHandCursor); d.setZValue(2 if l["id"] == current else 1)
                sc.addItem(d)
            sc.setSceneRect(-180 * K, -84 * K, 360 * K, 142 * K)
            if not self.zoomed: self.fit()

        def fit(self):
            self.resetTransform(); self.fitInView(self.scene().sceneRect(), Qt.KeepAspectRatio); self.zoomed = False

        def resizeEvent(self, e):
            super().resizeEvent(e)
            if not self.zoomed: self.fit()

        def base_scale(self):
            r = self.scene().sceneRect()
            return min(self.viewport().width() / r.width(), self.viewport().height() / r.height()) if r.width() else 1

        def wheelEvent(self, e):
            f = 1.25 ** (e.angleDelta().y() / 120); cur = self.transform().m11(); base = self.base_scale()
            f = max(base / cur, min(f, base * 24 / cur)); self.scale(f, f)
            self.zoomed = self.transform().m11() > base * 1.01

        def mousePressEvent(self, e):
            self.press = e.position(); super().mousePressEvent(e)

        def mouseReleaseEvent(self, e):
            super().mouseReleaseEvent(e)
            if self.press is not None and (e.position() - self.press).manhattanLength() < 5:
                it = self.itemAt(e.position().toPoint())
                lid = it.data(0) if it else None
                if lid:
                    l = find(self.owner.locs, lid)
                    if l and QMessageBox.question(self, "sharkwg", f"Connect to {label(l)}?") == QMessageBox.Yes:
                        self.owner.stack.setCurrentIndex(0); self.owner.go(l)
            self.press = None

    class Win(QWidget):
        def __init__(self):
            super().__init__()
            self.setWindowTitle("sharkwg plus"); self.setMinimumSize(420, 700); self.resize(560, 900)
            self.setStyleSheet(CSS); self.setWindowIcon(dot_icon(ACCENT))
            self.bus = Bus(); self.bus.done.connect(self.on_done)
            self.state = load_state(); self.locs = fetch_locations(); self.busy = False
            self.connected = False; self.icons = {}; self.pings = cached_pings()["ms"]
            self.sort = None; self.paused_until = 0; self.user_down = True; self.retries = 0
            self.last_ssid = None; self.last_rotate = time.time()
            self.stack = QStackedWidget(); lay = QVBoxLayout(self); lay.setContentsMargins(0, 0, 0, 0)
            lay.addWidget(self.stack)
            self.build_home(); self.build_picker(); self.build_settings(); self.build_stats(); self.build_map(); self.build_tray()
            self.timer = QTimer(self, timeout=self.poll); self.timer.start(3000)
            self.bg("refresh", lambda: fetch_locations(refresh=True))
            self.bg("flags", self.load_flags)
            self.connected = is_up(); self.user_down = not self.connected
            self.poll(); QTimer.singleShot(300, self.redraw_maps)
            if time.time() - cached_pings()["t"] > 600:     # so map hovers show fresh pings
                QTimer.singleShot(2000, self.run_ping)
            st = settings()
            if st["autoconnect_startup"] and not self.connected and not official_app_up() and not os.environ.get("SHARKWG_TEST"):
                QTimer.singleShot(1500, self.toggle)

        # ---- helpers
        def bg(self, tag, fn):
            def run():
                try: res = fn()
                except Exception as e: res = e
                self.bus.done.emit(tag, res)
            threading.Thread(target=run, daemon=True).start()

        def load_flags(self):
            from concurrent.futures import ThreadPoolExecutor
            uniq = list({l["cc"]: l for l in self.locs if l.get("flag")}.values())
            with ThreadPoolExecutor(8) as ex:           # first run downloads ~100 flags; do it 8 at a time
                paths = list(ex.map(flag_path, uniq))
            return {l["cc"]: str(p) for l, p in zip(uniq, paths) if p}

        def icon_for(self, loc):
            if loc and loc.get("cc") in self.icons:
                return self.icons[loc["cc"]]
            return QIcon.fromTheme("network-vpn")

        def selected(self):
            last = self.state.get("last", "smart")
            return find(self.locs, last) if last != "smart" else None

        # ---- home
        def title_html(self):
            return f"<b>shark</b>wg <span style='color:{ACCENT}'>plus</span>"

        def show_accent(self):
            self.accent_edit.setText(ACCENT)
            self.accent_btn.setStyleSheet(f"background:{ACCENT}; border-radius:6px; min-width:36px; min-height:22px;")

        def build_home(self):
            w = QWidget(); v = QVBoxLayout(w); v.setContentsMargins(24, 14, 24, 20)
            top = QHBoxLayout(); t = self.title_lbl = QLabel(self.title_html())
            t.setStyleSheet("font-size:16px")
            gear = QPushButton("⚙", objectName="flat"); gear.setToolTip("Settings")
            gear.clicked.connect(lambda: (self.load_settings_page(), self.stack.setCurrentIndex(2)))
            statsb = QPushButton("📊", objectName="flat"); statsb.setToolTip("Statistics")
            statsb.clicked.connect(lambda: (self.fill_stats(), self.stack.setCurrentIndex(3)))
            menu_btn = QPushButton("⋮", objectName="flat"); m = QMenu(self)
            m.addAction("Refresh locations", lambda: self.bg("refresh", lambda: fetch_locations(refresh=True)))
            self.bypass_menu = m.addMenu("Launch app (Bypasser)")
            self.bypass_menu.menuAction().setVisible(os.name != "nt")
            acc = m.addMenu("Surfshark account features")
            for name, url in ACCOUNT_LINKS.items():
                acc.addAction(name, lambda u=url: QDesktopServices.openUrl(QUrl(u)))
            m.addAction("Check IP / DNS leaks", lambda: self.bg("leak", leak_check))
            m.addAction("Add dedicated IP…", self.add_dedicated)
            m.addAction("Open configs folder", lambda: open_path(CUSTOM))
            m.addAction("Quit", self.quit); menu_btn.setMenu(m)
            top.addWidget(t); top.addStretch()
            mapb = QPushButton("🗺", objectName="flat"); mapb.setToolTip("Map")
            mapb.clicked.connect(self.open_map)
            for b in (mapb, statsb, gear, menu_btn): top.addWidget(b)
            v.addLayout(top); v.addSpacing(16)
            self.power = QPushButton("⏻", objectName="power"); self.power.setFixedSize(170, 170)
            self.power.setCursor(Qt.PointingHandCursor); self.power.clicked.connect(self.toggle)
            v.addWidget(self.power, 0, Qt.AlignHCenter); v.addSpacing(12)
            self.status = QLabel("Not connected", objectName="status", alignment=Qt.AlignCenter)
            self.sub = sub(); self.sub.setAlignment(Qt.AlignCenter)
            self.features = sub(); self.features.setAlignment(Qt.AlignCenter)
            self.live = sub(); self.live.setAlignment(Qt.AlignCenter)
            for x in (self.status, self.sub, self.live, self.features): v.addWidget(x)
            row = QHBoxLayout(); row.addStretch()
            self.pausebtn = QPushButton("Pause", objectName="chip"); pm = QMenu(self)
            for mins in (5, 15, 30, 60):
                pm.addAction(f"{mins} minutes", lambda m=mins: self.pause(m))
            self.pausebtn.setMenu(pm)
            self.speedbtn = QPushButton("Speed test", objectName="chip"); self.speedbtn.clicked.connect(self.run_speed)
            row.addWidget(self.pausebtn); row.addWidget(self.speedbtn); row.addStretch(); v.addLayout(row)
            self.speedlbl = sub(); self.speedlbl.setAlignment(Qt.AlignCenter); v.addWidget(self.speedlbl)
            self.shortrow = QHBoxLayout(); v.addLayout(self.shortrow)
            self.homemap = MapView(self); v.addWidget(self.homemap, 1)
            v.addWidget(sub("Selected location"))
            self.locbtn = QPushButton(objectName="loc"); self.locbtn.setMinimumHeight(56)
            bl = QHBoxLayout(self.locbtn); bl.setContentsMargins(12, 6, 12, 6)
            self.locflag = QLabel(); self.loctext = QLabel(); self.loctext.setWordWrap(True)
            arrow = QLabel("›")
            for lb in (self.locflag, self.loctext, arrow):
                lb.setAttribute(Qt.WA_TransparentForMouseEvents); lb.setStyleSheet("background:transparent")
            arrow.setStyleSheet("background:transparent;font-size:18px")
            bl.addWidget(self.locflag); bl.addWidget(self.loctext, 1); bl.addWidget(arrow)
            self.locbtn.setCursor(Qt.PointingHandCursor); self.locbtn.clicked.connect(self.open_picker)
            v.addWidget(self.locbtn); v.addSpacing(8)
            v.addWidget(sub("Dedicated IP"))
            self.dipbox = QVBoxLayout(); v.addLayout(self.dipbox)
            v.addWidget(sub("Recent"))
            self.chips = QVBoxLayout(); v.addLayout(self.chips)
            self.stack.addWidget(w); self.refresh_home()

        def refresh_home(self):
            if not self.isVisible():
                self._stale = True; return
            sel = self.selected()
            shown = sel or smart(self.locs, self.pings)
            txt = label(sel) if sel else f"Smart location: {label(shown) if shown else '…'}"
            if shown and self.pings.get(shown["id"]): txt += f"  ·  {self.pings[shown['id']]} ms"
            self.loctext.setText(txt); self.locflag.setPixmap(self.icon_for(shown).pixmap(28, 20))
            dsig = (tuple(l["id"] for l in self.locs if l["kind"] == "dedicated"), self.connected,
                    (self.selected() or {}).get("id"), len(self.icons))
            if dsig != getattr(self, "_dip_sig", None):
                self._dip_sig = dsig
                while self.dipbox.count():
                    it = self.dipbox.takeAt(0)
                    if it.widget(): it.widget().deleteLater()
                ded = [l for l in self.locs if l["kind"] == "dedicated"]
                for l in ded:
                    on = self.connected and (self.selected() or {}).get("id") == l["id"]
                    b = QPushButton(("●  " if on else "") + label(l), objectName="chip"); b.setIcon(self.icon_for(l))
                    b.setStyleSheet("text-align:left" + (f"; border-color:{ACCENT}" if on else ""))
                    b.setToolTip("Disconnect" if on else "Connect to your dedicated IP")
                    b.clicked.connect(self.toggle if on else (lambda _=0, l=l: self.go(l)))
                    self.dipbox.addWidget(b)
                if not ded:
                    b = QPushButton("＋ Add your dedicated IP…", objectName="chip"); b.setStyleSheet("text-align:left")
                    b.clicked.connect(self.add_dedicated); self.dipbox.addWidget(b)
            st = settings()
            sig = (tuple(self.state.get("recent", [])), self.connected, tuple(st["shortcuts"]), tuple(st["bypass_apps"]), len(self.icons))
            rebuild = sig != getattr(self, "_home_sig", None); self._home_sig = sig
            while rebuild and self.chips.count():
                it = self.chips.takeAt(0)
                if it.widget(): it.widget().deleteLater()
            for rid in (self.state.get("recent", []) if rebuild else []):
                l = find(self.locs, rid)
                if not l: continue
                b = QPushButton(label(l), objectName="chip"); b.setIcon(self.icon_for(l))
                b.setStyleSheet("text-align:left"); b.clicked.connect(lambda _=0, l=l: self.go(l))
                self.chips.addWidget(b)
            st = settings(); s = session() if self.connected else None
            proto = (s or {}).get("proto", "openvpn-tcp" if st["noborders"] else st["protocol"])
            feats = [PROTOCOLS[proto]]
            if st["noborders"]: feats.append("NoBorders")
            if st["multihop_entry"] and proto == "wireguard":
                e = find(self.locs, st["multihop_entry"]); feats.append(f"MultiHop via {e['city'] if e else '?'}")
            for k, n in (("killswitch", "Kill switch"), ("cleanweb", "CleanWeb"), ("invisible_lan", "Invisible on LAN"),
                         ("rotating_ip", "Rotating IP"), ("small_packets", "Small packets")):
                if st[k]: feats.append(n)
            if st["bypass_sites"] or st["bypass_apps"]: feats.append("Bypasser")
            self.features.setText(" · ".join(feats))
            paused = self.paused_until > time.time()
            color = ACCENT if self.connected else ("#d9a400" if self.busy or paused else "#3a3f47")
            if getattr(self, "_power_color", None) != color:
                self._power_color = color; self.power.setStyleSheet(f"background:{color};")
            self.pausebtn.setEnabled(self.connected)
            if not rebuild: return
            self.bypass_menu.clear()
            for c in st["bypass_apps"]:
                self.bypass_menu.addAction(c, lambda c=c: self.bg("bypass", lambda: launch_bypassed(c)))
            if not st["bypass_apps"]:
                self.bypass_menu.addAction("(add apps in Settings → Bypasser)").setEnabled(False)
            while self.shortrow.count():
                it = self.shortrow.takeAt(0)
                if it.widget(): it.widget().deleteLater()
            if self.connected and st["shortcuts"]:
                self.shortrow.addStretch()
                for e in st["shortcuts"][:5]:
                    b = QPushButton(e.split("=", 1)[0].strip() if "=" in e else e[:18], objectName="chip")
                    b.setToolTip(e); b.clicked.connect(lambda _=0, e=e: run_shortcut(e)); self.shortrow.addWidget(b)
                self.shortrow.addStretch()

        # ---- picker
        def build_picker(self):
            w = QWidget(); v = QVBoxLayout(w); v.setContentsMargins(12, 12, 12, 12)
            h = QHBoxLayout(); back = QPushButton("‹", objectName="flat")
            back.clicked.connect(lambda: self.stack.setCurrentIndex(0))
            self.search = QLineEdit(placeholderText="Search for a country or city")
            self.search.textChanged.connect(self.fill_tree)
            self.pingbtn = QPushButton("Ping all", objectName="chip"); self.pingbtn.clicked.connect(self.run_ping)
            h.addWidget(back); h.addWidget(self.search); h.addWidget(self.pingbtn); v.addLayout(h)
            self.tree = QTreeWidget(); self.tree.setColumnCount(4)
            self.tree.setHeaderLabels(["Location", "Ping", "Load", "★"])
            hi = self.tree.headerItem()
            hi.setToolTip(0, "Click Ping or Load to sort (again to flip); click Location for the grouped view")
            hi.setToolTip(1, "Round-trip time from your PC to the server (lower = snappier)")
            hi.setToolTip(2, "How busy the server is right now (lower = more free bandwidth)")
            self.tree.setIconSize(QSize(24, 16)); self.tree.setIndentation(14); self.tree.setTextElideMode(Qt.ElideNone)
            hd = self.tree.header(); hd.setStretchLastSection(False)
            hd.setSectionResizeMode(0, QHeaderView.Stretch); hd.setMinimumSectionSize(40)
            for c in (1, 2, 3): hd.setSectionResizeMode(c, QHeaderView.ResizeToContents)
            hd.setSectionsClickable(True); hd.sectionClicked.connect(self.header_click)
            self.tree.itemClicked.connect(self.tree_click); v.addWidget(self.tree)
            self.pinginfo = sub(); v.addWidget(self.pinginfo)
            v.addWidget(sub("Click a location to connect · ☆ to favorite · Load = how busy the server is"))
            self.stack.addWidget(w)

        def open_picker(self):
            self.fill_tree(); self.stack.setCurrentIndex(1); self.search.setFocus()
            if time.time() - cached_pings()["t"] > 600: self.run_ping()
            else: self.show_ping_age()

        def show_ping_age(self):
            age = int((time.time() - cached_pings()["t"]) / 60)
            how = "direct from your PC" if settings()["icmp_bypass"] or not self.connected else "through the VPN"
            self.pinginfo.setText(f"Pings measured {age} min ago, {how}.")

        def run_ping(self):
            self.pingbtn.setEnabled(False); self.pinginfo.setText("Pinging all locations…")
            self.bg("ping", lambda: ping_all(self.locs))

        def add_loc(self, parent, l, full=False):
            ms = self.pings.get(l["id"])
            it = QTreeWidgetItem(parent, [label(l) if full else l["city"] + (" (static IP)" if l["kind"] == "static" else ""),
                                          f"{ms} ms" if ms else "–",
                                          f"{l['load']}%" if l["kind"] not in OWN else "",
                                          "★" if l["id"] in self.state["favorites"] else "☆"])
            it.setIcon(0, self.icon_for(l)); it.setData(0, Qt.UserRole, l["id"]); it.setToolTip(0, label(l))
            it.setForeground(1, QColor(ACCENT if ms and ms < 150 else "#d9a400" if ms and ms < 250 else "#c0504d"))
            it.setForeground(3, QColor(ACCENT)); it.setForeground(2, QColor("#9aa0a6"))
            return it

        def header_click(self, col):
            if col in (1, 2):
                self.sort = (col, not self.sort[1]) if self.sort and self.sort[0] == col else (col, True)
            elif col == 0:
                self.sort = None
            names = ["Location", "Ping", "Load", "★"]
            if self.sort: names[self.sort[0]] += " ▲" if self.sort[1] else " ▼"
            self.tree.setHeaderLabels(names); self.fill_tree()

        def fill_tree(self):
            q = self.search.text().lower().strip(); self.tree.clear()
            locs = visible(self.locs)
            match = [l for l in locs if not q or q in label(l).lower() or q == l["cc"].lower()]
            if self.sort:
                col, asc = self.sort
                key = (lambda l: self.pings.get(l["id"]) or 99999) if col == 1 else (lambda l: l["load"])
                for l in sorted([l for l in match if l["kind"] not in OWN or col == 1], key=key, reverse=not asc):
                    self.add_loc(self.tree.invisibleRootItem(), l, full=True)
                return
            def group(name):
                g = QTreeWidgetItem(self.tree, [name]); f = g.font(0); f.setBold(True); g.setFont(0, f)
                g.setFlags(Qt.ItemIsEnabled); return g
            ded = [l for l in match if l["kind"] == "dedicated"]
            if ded or not q:
                g = group("Dedicated IP"); g.setExpanded(True)
                for l in ded: self.add_loc(g, l, full=True)
                if not ded:
                    a = QTreeWidgetItem(g, ["＋ Add your dedicated IP…"]); a.setData(0, Qt.UserRole, "add-dedicated")
                    a.setForeground(0, QColor(ACCENT))
            if not q:
                g = group("Recommended")
                sm = QTreeWidgetItem(g, ["Smart location", "", "", ""]); sm.setData(0, Qt.UserRole, "smart")
                sm.setIcon(0, QIcon.fromTheme("starred"))
                ex = {c.upper() for c in settings()["exclude_countries"]}
                for l in sorted([l for l in locs if l["kind"] == "generic" and not l["virtual"]
                                 and l["cc"] not in ex and self.pings.get(l["id"])],
                                key=lambda l: self.pings[l["id"]])[:5]:
                    self.add_loc(g, l, full=True)
                g.setExpanded(True)
            favs = [l for l in match if l["id"] in self.state["favorites"]]
            if favs:
                g = group("★ Favorites")
                for l in favs: self.add_loc(g, l, full=True)
                g.setExpanded(True)
            by_region = {}
            for l in match:
                if l["kind"] == "dedicated": continue
                by_region.setdefault(l["region"], {}).setdefault(l["country"], []).append(l)
            for region in sorted(by_region):
                g = group(region); g.setExpanded(bool(q) or region == "Custom")
                for country in sorted(by_region[region]):
                    ls = sorted(by_region[region][country], key=lambda l: (l["kind"], l["city"]))
                    if len(ls) == 1:
                        self.add_loc(g, ls[0], full=True)
                    else:
                        c = QTreeWidgetItem(g, [country]); c.setIcon(0, self.icon_for(ls[0]))
                        c.setFlags(Qt.ItemIsEnabled); c.setExpanded(bool(q))
                        for l in ls: self.add_loc(c, l)

        def add_dedicated(self):
            from PySide6.QtWidgets import QFileDialog, QMessageBox
            QMessageBox.information(self, "Add dedicated IP",
                "sharkwg connects to your dedicated IP with its WireGuard config file:\n\n"
                "1. Open my.surfshark.com → VPN → Manual setup → WireGuard.\n"
                "2. Choose your Dedicated IP as the location and download the .conf file.\n"
                "3. Select that file in the next window.\n\n"
                "It shows up under \"Dedicated IP\" at the top of the location list.")
            p, _ = QFileDialog.getOpenFileName(self, "Dedicated IP WireGuard config", str(Path.home() / "Downloads"),
                                               "WireGuard config (*.conf)")
            if not p: return
            t = Path(p).read_text(errors="replace")
            if not all(k in t for k in ("[Interface]", "PrivateKey", "[Peer]", "Endpoint")):
                QMessageBox.warning(self, "sharkwg", "That file isn't a WireGuard config."); return
            import re
            dst = DEDICATED / (re.sub(r"[^\w.-]", "_", Path(p).stem)[:40] + ".conf")
            dst.write_text(t); os.chmod(dst, 0o600)
            self.bg("refresh", lambda: fetch_locations(refresh=True))

        def tree_click(self, item, col):
            lid = item.data(0, Qt.UserRole)
            if lid == "add-dedicated":
                self.add_dedicated(); return
            if not lid:
                item.setExpanded(not item.isExpanded()); return
            if col == 3 and lid != "smart":
                f = self.state["favorites"]
                f.remove(lid) if lid in f else f.append(lid)
                save_state(self.state); self.fill_tree(); return
            self.stack.setCurrentIndex(0)
            if lid == "smart":
                self.state["last"] = "smart"; save_state(self.state); self.go(smart(self.locs, self.pings))
            else:
                self.go(find(self.locs, lid))

        # ---- settings page
        def build_settings(self):
            outer = QWidget(); ov = QVBoxLayout(outer); ov.setContentsMargins(12, 12, 12, 12)
            h = QHBoxLayout(); back = QPushButton("‹", objectName="flat")
            back.clicked.connect(lambda: self.stack.setCurrentIndex(0))
            h.addWidget(back); h.addWidget(QLabel("<b>Settings</b>")); h.addStretch()
            save = QPushButton("Save", objectName="chip"); save.clicked.connect(self.save_settings_page)
            h.addWidget(save); ov.addLayout(h)
            sa = QScrollArea(); sa.setWidgetResizable(True); sa.setFrameShape(QScrollArea.NoFrame)
            body = QWidget(); v = QVBoxLayout(body); sa.setWidget(body); ov.addWidget(sa)
            self.w = {}
            def box(title, note=None):
                g = QGroupBox(title); f = QFormLayout(g); f.setRowWrapPolicy(QFormLayout.WrapLongRows)
                if note: f.addRow(sub(note))
                v.addWidget(g); return f
            def chk(key, text, f, tip=None):
                c = QCheckBox(text); c.setToolTip(tip or ""); self.w[key] = c; f.addRow(c)
                if tip: f.addRow(sub(tip))
                return c

            f = box("Connection")
            self.w["protocol"] = QComboBox()
            for k, n in PROTOCOLS.items(): self.w["protocol"].addItem(n, k)
            f.addRow("Protocol", self.w["protocol"])
            chk("noborders", "NoBorders / Camouflage", f,
                "OpenVPN TCP through Surfshark's obfuscated servers, for networks that block VPNs. Needs service credentials.")
            self.w["multihop_entry"] = QComboBox(); f.addRow("MultiHop entry", self.w["multihop_entry"])
            f.addRow(sub("MultiHop (WireGuard): your traffic goes through the entry server first, then the location you pick."))
            chk("small_packets", "Small packets", f, "Smaller MTU (1280) for unstable or mobile networks.")
            chk("rotating_ip", "Rotating IP", f, "Switches to another server IP in the same location on a timer (brief reconnect).")
            self.w["rotate_minutes"] = QSpinBox(); self.w["rotate_minutes"].setRange(5, 240); self.w["rotate_minutes"].setSuffix(" min")
            f.addRow("Rotate every", self.w["rotate_minutes"])

            f = box("Privacy and security")
            chk("killswitch", "Kill switch", f, "Blocks all internet if the VPN drops unexpectedly. Needs the root helper.")
            chk("allow_lan", "Allow LAN while the kill switch blocks", f)
            chk("invisible_lan", "Invisible on LAN", f, "Other devices on your local network can't reach this PC. Needs the root helper.")
            chk("cleanweb", "CleanWeb / Threat protection", f, "Blocks ads, trackers and malware domains (Mullvad blocking DNS, encrypted).")
            self.w["custom_dns"] = QLineEdit(placeholderText="e.g. 1.1.1.1, 9.9.9.9 (empty = Surfshark DNS)")
            f.addRow("Custom DNS", self.w["custom_dns"])

            f = box("Bypasser", "WireGuard only." + (" Windows: websites/IPs only (per-app needs a driver)." if os.name == "nt" else ""))
            self.w["bypass_mode"] = QComboBox()
            self.w["bypass_mode"].addItem("Bypass: listed sites/apps skip the VPN", "bypass")
            self.w["bypass_mode"].addItem("Route via VPN: only listed sites/apps use the VPN", "only")
            f.addRow(self.w["bypass_mode"])
            self.w["bypass_sites"] = QPlainTextEdit(placeholderText="one domain or IP per line"); self.w["bypass_sites"].setFixedHeight(80)
            f.addRow("Websites / IPs", self.w["bypass_sites"])
            self.w["bypass_apps"] = QPlainTextEdit(placeholderText="one command per line, e.g. steam"); self.w["bypass_apps"].setFixedHeight(80)
            if os.name != "nt": f.addRow("Apps (reverse mode: experimental)", self.w["bypass_apps"])
            else: self.w["bypass_apps"].hide()
            if os.name != "nt": f.addRow(sub("Start listed apps from ⋮ → Launch app (or `sharkwg-plus bypass <cmd>`); apps already running aren't affected. "
                         "In Route via VPN mode, DNS lookups still use your normal DNS and the kill switch only guards the listed apps."))

            f = box("Auto-connect")
            chk("autoconnect_startup", "Connect when the app starts", f)
            chk("launch_at_login", "Launch at login (in the tray)", f)
            chk("untrusted_wifi", "Connect automatically on untrusted Wi-Fi", f)
            self.w["trusted_ssids"] = QPlainTextEdit(placeholderText="trusted Wi-Fi names, one per line"); self.w["trusted_ssids"].setFixedHeight(60)
            f.addRow("Trusted networks", self.w["trusted_ssids"])
            tb = QPushButton("Trust the current Wi-Fi", objectName="chip"); tb.clicked.connect(self.trust_current)
            f.addRow(tb)

            f = box("Shortcuts", "Buttons shown on the home screen while connected. One per line: Name = command or URL")
            self.w["shortcuts"] = QPlainTextEdit(placeholderText="Discord = discord\nYouTube = https://youtube.com")
            self.w["shortcuts"].setFixedHeight(70); f.addRow(self.w["shortcuts"])

            f = box("Locations")
            self.w["exclude_countries"] = QLineEdit(placeholderText="ISO codes, e.g. US, GB")
            f.addRow("Smart location skips", self.w["exclude_countries"])
            chk("icmp_bypass", "Ping outside the VPN", f, "Accurate per-location ping; pings sent while connected reveal your real IP to the pinged server.")
            chk("notifications", "Desktop notifications", f)

            f = box("Appearance", "Accent color for buttons, highlights, the map and the tray icon. Applies instantly.")
            row = QHBoxLayout()
            self.accent_btn = QPushButton(); self.accent_btn.setToolTip("Open the color picker (RGB, HSV or hex)")
            self.accent_btn.clicked.connect(self.pick_accent)
            self.accent_edit = QLineEdit(maxLength=7, placeholderText="#02bd88"); self.accent_edit.setFixedWidth(90)
            self.accent_edit.setToolTip("Type a hex color, e.g. #02bd88, and press Enter")
            self.accent_edit.returnPressed.connect(lambda: self.set_accent(self.accent_edit.text().strip()) if _accent(
                self.accent_edit.text().strip()) else self.show_accent())
            rb = QPushButton("Reset", objectName="chip"); rb.setToolTip("Back to the default green (#02bd88)")
            rb.clicked.connect(lambda: self.set_accent("#02bd88"))
            for x in (self.accent_btn, self.accent_edit, rb): row.addWidget(x)
            row.addStretch(); f.addRow("Accent", row); self.show_accent()

            f = box("Service credentials", "For OpenVPN, IKEv2 and NoBorders. Find them at my.surfshark.com → Manual setup → Credentials. Stored only on this PC (mode 600).")
            self.cu = QLineEdit(placeholderText="service username"); self.cp = QLineEdit(placeholderText="service password")
            self.cp.setEchoMode(QLineEdit.Password)
            self.cred_lbl = QLabel(); self.cred_lbl.setWordWrap(True); f.addRow(self.cred_lbl)
            gb = QPushButton("Get my credentials ↗", objectName="chip")
            gb.setToolTip("Opens my.surfshark.com → VPN → Manual setup. Sign in, pick any protocol,\n"
                          "then open the Credentials tab to copy your service username and password.\n"
                          "These are NOT your Surfshark e-mail and password.")
            gb.clicked.connect(lambda: QDesktopServices.openUrl(QUrl("https://my.surfshark.com/vpn/manual-setup/main")))
            f.addRow(gb)
            f.addRow("Username", self.cu); f.addRow("Password", self.cp)
            self.ca_lbl = sub(); f.addRow(self.ca_lbl)
            cab = QPushButton("Choose IKEv2 certificate…", objectName="chip"); cab.clicked.connect(self.pick_ca)
            cab.setToolTip("Optional. Pick Surfshark's IKEv2 root certificate (.crt/.pem), downloadable at\n"
                           "my.surfshark.com → Manual setup → IKEv2. Without it, the system's built-in\n"
                           "certificate authorities are tried, which usually works.")
            f.addRow(cab)

            if os.name == "nt":
                f = box("System", "Needs WireGuard for Windows (wireguard.com/install); OpenVPN needs OpenVPN Community. "
                                  "Kill switch = WireGuard's 'block untunneled traffic'; it can't combine with website bypass or Allow LAN.")
                self.helper_lbl = sub(); v.addStretch(); self.stack.addWidget(outer); return
            f = box("System")
            self.helper_lbl = sub(); f.addRow(self.helper_lbl)
            hb = QPushButton("Install / update root helper", objectName="chip"); hb.clicked.connect(self.install_helper)
            hb.setToolTip("Installs a small root helper (asks for your password once). It's needed for the kill switch,\n"
                          "Invisible on LAN and per-app bypass, so sharkwg doesn't have to ask for your password every time.\n"
                          "Run it again after updating sharkwg.")
            f.addRow(hb)
            ib = QPushButton("Install IKEv2 support", objectName="chip")
            ib.clicked.connect(lambda: self.bg("msg", lambda: (helper("install-ikev2"), "IKEv2 support installed.")[1]))
            ib.setToolTip("Installs strongSwan, the system component NetworkManager uses for IKEv2 connections\n"
                          "(asks for your password). Only needed if you use the IKEv2 protocol.")
            f.addRow(ib)
            v.addStretch(); self.stack.addWidget(outer)

        def load_settings_page(self):
            st = settings()
            for k, c in self.w.items():
                if isinstance(c, QCheckBox): c.setChecked(bool(st[k]))
            p = self.w["protocol"]; p.setCurrentIndex(max(0, p.findData(st["protocol"])))
            mh = self.w["multihop_entry"]; mh.clear(); mh.addItem("Off", "")
            for l in sorted([l for l in self.locs if l["kind"] == "generic" and not l["virtual"]], key=label):
                mh.addItem(label(l), l["id"])
            mh.setCurrentIndex(max(0, mh.findData(st["multihop_entry"])))
            self.w["rotate_minutes"].setValue(st["rotate_minutes"])
            self.w["custom_dns"].setText(", ".join(st["custom_dns"]))
            bm = self.w["bypass_mode"]; bm.setCurrentIndex(max(0, bm.findData(st["bypass_mode"])))
            for k in ("bypass_sites", "bypass_apps", "trusted_ssids", "shortcuts"):
                self.w[k].setPlainText("\n".join(st[k]))
            self.w["exclude_countries"].setText(", ".join(st["exclude_countries"]))
            u, _ = creds(); self.cu.setText(u or ""); self.cp.clear()
            self.cp.setPlaceholderText("saved (type to change)" if u else "service password")
            self.cred_lbl.setText(f"✓ Credentials saved for <b>{__import__('html').escape(u)}</b>. You're all set: OpenVPN, IKEv2 and NoBorders will use them."
                                  if u and creds()[1] else "No credentials saved yet. Use the button below to find them.")
            self.cred_lbl.setStyleSheet(f"color:{ACCENT}" if u and creds()[1] else "color:#9aa0a6")
            self.ca_lbl.setText(f"IKEv2 certificate: {'set' if IKE_CA.exists() else 'not set (system CAs will be tried)'}")
            if os.name == "nt": return
            self.helper_lbl.setText("Root helper: " + ("installed" if helper_installed() else
                                    "not installed (needed for kill switch, Invisible on LAN, app bypass)"))

        def save_settings_page(self):
            st = settings()
            for k, c in self.w.items():
                if isinstance(c, QCheckBox): st[k] = c.isChecked()
            st["protocol"] = self.w["protocol"].currentData()
            st["multihop_entry"] = self.w["multihop_entry"].currentData() or ""
            st["rotate_minutes"] = self.w["rotate_minutes"].value()
            st["custom_dns"] = [x.strip() for x in self.w["custom_dns"].text().replace(";", ",").split(",") if is_ip(x.strip())]
            st["bypass_mode"] = self.w["bypass_mode"].currentData()
            for k in ("bypass_sites", "bypass_apps", "trusted_ssids", "shortcuts"):
                st[k] = [x.strip() for x in self.w[k].toPlainText().splitlines() if x.strip()]
            st["exclude_countries"] = [x.strip().upper() for x in self.w["exclude_countries"].text().split(",") if x.strip()]
            needs = [n for k, n in (("killswitch", "Kill switch"), ("invisible_lan", "Invisible on LAN")) if st[k]]
            if st["bypass_apps"]: needs.append("app bypass")
            if needs and not helper_installed():
                QMessageBox.information(self, "sharkwg", f"{', '.join(needs)} need the root helper. Install it below.")
            save_settings(st); set_autostart(st["launch_at_login"])
            if self.cu.text().strip() and (self.cp.text() or creds()[1]):
                _write_private(CREDS, json.dumps({"user": self.cu.text().strip(), "pass": self.cp.text() or creds()[1]}))
                self.load_settings_page()
            if not self.connected:
                self.bg("fwidle", lambda: fw_apply(connected=False))
            self.refresh_home(); self.stack.setCurrentIndex(0)
            if self.connected:
                if QMessageBox.question(self, "sharkwg", "Reconnect now to apply the changes?") == QMessageBox.Yes:
                    s = session(); l = find(self.locs, s["id"]) if s else None
                    if l: self.go(l)

        def pick_ca(self):
            p, _ = QFileDialog.getOpenFileName(self, "Surfshark IKEv2 certificate", str(Path.home()), "Certificates (*.crt *.pem *.cer *.der)")
            if p:
                IKE_CA.write_bytes(Path(p).read_bytes()); self.load_settings_page()

        def trust_current(self):
            ssid = wifi_ssid()
            if not ssid:
                QMessageBox.information(self, "sharkwg", "Not connected to Wi-Fi."); return
            cur = self.w["trusted_ssids"].toPlainText().splitlines()
            if ssid not in cur: self.w["trusted_ssids"].setPlainText("\n".join(cur + [ssid]))

        def install_helper(self):
            import shutil, tempfile
            src = Path(__file__).resolve().parent
            h, p = src / "sharkwg-helper", src / "io.github.sharkwg.helper.policy"
            if not h.exists() or not p.exists():
                QMessageBox.warning(self, "sharkwg", f"Helper files not found next to {Path(__file__).name}."); return
            tmp = Path(tempfile.mkdtemp(prefix="sharkwg-"))      # root can't read an AppImage's FUSE mount
            h, p = Path(shutil.copy(h, tmp)), Path(shutil.copy(p, tmp))
            script = (f"install -Dm755 -o root -g root '{h}' {HELPER} && "
                      f"install -Dm644 -o root -g root '{p}' /usr/share/polkit-1/actions/io.github.sharkwg.helper.policy")
            self.bg("msg", lambda: (subprocess.run(["pkexec", "sh", "-c", script], check=True), "Root helper installed.")[1])

        # ---- map page
        def build_map(self):
            w = QWidget(); v = QVBoxLayout(w); v.setContentsMargins(12, 12, 12, 12)
            h = QHBoxLayout(); back = QPushButton("‹", objectName="flat")
            back.clicked.connect(lambda: self.stack.setCurrentIndex(0))
            fit = QPushButton("Fit", objectName="chip"); fit.clicked.connect(lambda: self.map.fit())
            h.addWidget(back); h.addWidget(QLabel("<b>Map</b>")); h.addStretch(); h.addWidget(fit); v.addLayout(h)
            self.map = MapView(self); v.addWidget(self.map, 1)
            v.addWidget(sub("Dot color = load: green under 40%, yellow under 70%, red above. "
                            "Hover for ping/load, click to connect. Scroll to zoom, drag to pan."))
            self.stack.addWidget(w)

        def redraw_maps(self):
            s = session() if self.connected else None
            maps = [self.homemap] + ([self.map] if self.stack.currentIndex() == 4 else [])
            for mp in maps:
                try: mp.draw(self.locs, self.pings, s and s["id"])
                except Exception: pass

        def open_map(self):
            s = session() if self.connected else None
            self.stack.setCurrentIndex(4)
            try: self.map.draw(self.locs, self.pings, s and s["id"])
            except Exception as e: QMessageBox.warning(self, "sharkwg", f"Map failed: {e}")

        # ---- stats page
        def build_stats(self):
            w = QWidget(); v = QVBoxLayout(w); v.setContentsMargins(12, 12, 12, 12)
            h = QHBoxLayout(); back = QPushButton("‹", objectName="flat")
            back.clicked.connect(lambda: self.stack.setCurrentIndex(0))
            h.addWidget(back); h.addWidget(QLabel("<b>Statistics</b>")); h.addStretch(); v.addLayout(h)
            self.stats_lbl = QLabel(); self.stats_lbl.setWordWrap(True); self.stats_lbl.setTextFormat(Qt.RichText)
            self.stats_lbl.setAlignment(Qt.AlignTop); v.addWidget(self.stats_lbl); v.addStretch()
            self.stack.addWidget(w)

        def fill_stats(self):
            s = stats_summary()
            rows = "".join(f"<tr><td>{n}</td><td>&nbsp;{hms(t)}</td><td>&nbsp;↓ {human(rx)}</td><td>&nbsp;↑ {human(tx)}</td>"
                           f"<td>&nbsp;{c} sessions</td></tr>"
                           for n, (t, rx, tx, c) in (("Today", s["today"]), ("7 days", s["week"]), ("All time", s["all"])))
            top = "".join(f"<tr><td>{hms(t)}</td><td>&nbsp;{n}</td></tr>" for n, t in s["top"])
            cur = ""
            ss = session()
            if ss and self.connected:
                t = traffic()
                cur = (f"<p><b>Current session</b><br>{ss['label']} · {PROTOCOLS[ss['proto']]} · {hms(time.time() - ss['start'])}"
                       + (f" · ↓ {human(t[0])} ↑ {human(t[1])}" if t else "") + "</p>")
            self.stats_lbl.setText(f"{cur}<p><b>Usage</b></p><table>{rows}</table><p><b>Most used locations</b></p><table>{top}</table>")

        # ---- tray
        def build_tray(self):
            self.tray = QSystemTrayIcon(dot_icon("#3a3f47"), self); TRAY[0] = self.tray
            m = QMenu(); self.tray_toggle = QAction("Connect", self, triggered=self.toggle)
            m.addAction(self.tray_toggle); self.recent_menu = m.addMenu("Recent servers")
            pm = m.addMenu("Pause")
            for mins in (5, 15, 30, 60): pm.addAction(f"{mins} minutes", lambda m=mins: self.pause(m))
            m.addAction("Show", self.showNormal); m.addSeparator(); m.addAction("Quit", self.quit)
            self.tray.setContextMenu(m)
            self.tray.activated.connect(lambda r: self.setVisible(not self.isVisible()) if r == QSystemTrayIcon.Trigger else None)
            self.tray.show()

        def update_tray(self):
            """Icon, tooltip and the recent-servers menu. Only touches the tray when something changed:
            every update is a D-Bus round trip to plasmashell."""
            cur = self.selected()
            recent = tuple(self.state.get("recent", []))
            sig = (self.connected, cur and cur["id"], recent, len(self.locs))
            if getattr(self, "_tray_sig", None) == sig: return
            self._tray_sig = sig
            self.tray.setIcon(dot_icon(ACCENT if self.connected else "#3a3f47"))
            self.tray.setToolTip("sharkwg – " + (f"connected to {label(cur)}" if self.connected and cur
                                                 else "connected" if self.connected else "not connected"))
            self.tray_toggle.setText("Disconnect" if self.connected else "Connect")
            self.recent_menu.clear()
            for rid in recent:
                l = find(self.locs, rid)
                if not l or l.get("id") != rid: continue
                a = self.recent_menu.addAction(self.icon_for(l), label(l), lambda l=l: self.go(l))
                if self.connected and cur and cur["id"] == rid:
                    a.setCheckable(True); a.setChecked(True)
            if self.recent_menu.isEmpty():
                self.recent_menu.addAction("No recent servers yet").setEnabled(False)

        def set_accent(self, color):
            """Re-colour everything: stylesheet, window/tray icon, power button, lists, map."""
            global ACCENT
            c = QColor(color)
            if not c.isValid(): return False
            ACCENT = c.name()
            st = settings(); st["accent"] = ACCENT; save_settings(st)
            self.setStyleSheet(make_css()); self.setWindowIcon(dot_icon(ACCENT))
            for a in ("_tray_sig", "_power_color", "_home_sig", "_dip_sig"): setattr(self, a, None)
            if self.connected: self.status.setStyleSheet(f"color:{ACCENT}")
            if hasattr(self, "title_lbl"): self.title_lbl.setText(self.title_html())
            if hasattr(self, "cred_lbl") and self.cred_lbl.styleSheet() != "color:#9aa0a6":
                self.cred_lbl.setStyleSheet(f"color:{ACCENT}")
            if hasattr(self, "accent_edit"): self.show_accent()
            self.update_tray(); self.refresh_home(); self.fill_tree()
            if hasattr(self, "redraw_maps"): self.redraw_maps()
            return True

        def pick_accent(self):
            from PySide6.QtWidgets import QColorDialog
            old = ACCENT
            d = QColorDialog(QColor(ACCENT), self); d.setWindowTitle("Accent color")
            d.setOption(QColorDialog.DontUseNativeDialog)          # has RGB, HSV and HTML (hex) fields
            d.currentColorChanged.connect(lambda c: self.set_accent(c.name()))   # live preview
            if not d.exec(): self.set_accent(old)

        def closeEvent(self, e):
            e.ignore(); self.hide()

        def showEvent(self, e):
            super().showEvent(e)
            if getattr(self, "_stale", False):
                self._stale = False; self._home_sig = None
                QTimer.singleShot(0, lambda: (self.refresh_home(), self.redraw_maps()))

        def quit(self):
            self.tray.hide(); QApplication.quit()

        # ---- actions
        def toggle(self):
            if self.busy: return
            if self.connected or self.paused_until > time.time():
                self.paused_until = 0; self.user_down = True
                self.set_busy("Disconnecting…"); self.bg("down", disconnect)
            else:
                self.go(self.selected() or smart(self.locs, self.pings))

        def go(self, loc, avoid_ip=None, quiet=False):
            if self.busy or not loc: return
            self.user_down = False; self.paused_until = 0
            self.set_busy(f"Connecting to {label(loc)}…")
            self.bg("up", lambda: connect(loc, avoid_ip))

        def pause(self, mins):
            if not self.connected or self.busy: return
            self.paused_until = time.time() + mins * 60; self.user_down = True
            self.set_busy("Pausing…"); self.bg("down", disconnect)

        def set_busy(self, text):
            self.busy = True
            if " to " in text:
                a, b = text.split(" to ", 1); self.status.setText(a); self.sub.setText(b.rstrip("…"))
            else:
                self.status.setText(text); self.sub.setText("")
            self.refresh_home()

        def run_speed(self):
            self.speedbtn.setEnabled(False); self.speedlbl.setText("Testing… (about 20 s)")
            self.bg("speed", speedtest)

        def poll(self):
            if not self.busy: self.bg("poll", is_up)

        def watchdog(self):
            """Auto-connect, pause resume, IP rotation and unexpected-drop recovery."""
            st = settings(); now = time.time()
            if self.busy or official_app_up() or os.environ.get("SHARKWG_TEST"): return
            if self.paused_until and now >= self.paused_until:
                self.paused_until = 0; self.go(self.selected() or smart(self.locs, self.pings)); return
            if self.paused_until: return
            if not self.connected and session() and not self.user_down:
                self.retries += 1
                if self.retries <= 5:
                    s = session(); l = find(self.locs, s["id"])
                    notify("VPN connection lost", "Reconnecting…" + (" Kill switch is blocking traffic." if st["killswitch"] else ""))
                    self.go(l); return
            if not self.connected and st["untrusted_wifi"]:
                ssid = wifi_ssid()
                if ssid and ssid != self.last_ssid and ssid not in st["trusted_ssids"]:
                    self.last_ssid = ssid; notify("Untrusted Wi-Fi", f"Connecting the VPN on {ssid}")
                    self.go(self.selected() or smart(self.locs, self.pings)); return
                self.last_ssid = ssid
            if self.connected and st["rotating_ip"] and now - self.last_rotate > st["rotate_minutes"] * 60:
                s = session()
                if s and s["proto"] == "wireguard" and not s.get("hop"):
                    self.last_rotate = now; l = find(self.locs, s["id"])
                    if l: self.go(l, avoid_ip=s["ip"])

        def on_done(self, tag, res):
            if tag == "flags" and isinstance(res, dict):
                self.icons = {cc: QIcon(p) for cc, p in res.items()}; self.refresh_home(); return
            if tag == "refresh" and isinstance(res, list) and res:
                self.locs = res; self.refresh_home(); self.redraw_maps(); return
            if tag == "msg":
                QMessageBox.information(self, "sharkwg", str(res)); self.load_settings_page(); return
            if tag in ("bypass", "fwidle"):
                if isinstance(res, Exception): QMessageBox.warning(self, "sharkwg", str(res))
                return
            if tag == "ping":
                self.pingbtn.setEnabled(True)
                if isinstance(res, dict): self.pings = res; self.fill_tree(); self.refresh_home(); self.show_ping_age(); self.redraw_maps()
                else: self.pinginfo.setText(f"Ping failed: {res}")
                return
            if tag == "speed":
                self.speedbtn.setEnabled(True)
                self.speedlbl.setText(f"Ping {res[0]} ms · ↓ {res[1]} Mbps · ↑ {res[2]} Mbps" + ("" if self.connected else "  (VPN off)")
                                      if isinstance(res, tuple) else f"Speed test failed: {res}")
                return
            if tag == "leak":
                if isinstance(res, Exception): QMessageBox.warning(self, "sharkwg", str(res)); return
                QMessageBox.information(self, "IP / DNS check",
                    f"Public IP: {res['ip']}\n{res['where']} · {res['isp']}\nSurfshark says: "
                    f"{'protected' if res['secured'] else 'NOT protected'}\n\nDNS resolver websites see: "
                    f"{res['dns']} ({res['dns_org'] or '?'})\n\n"
                    + ("⚠ Possible DNS leak: this is the same resolver as without the VPN." if res["leak"]
                       else "No DNS leak detected." if self.connected else
                       "VPN is off; this result is saved as your baseline for leak checks."))
                return
            if tag == "ip":
                if self.connected and isinstance(res, dict):
                    self.sub.setText(f"{res.get('city')}, {res.get('country')} · {res.get('ip')}")
                return
            if tag in ("up", "down"):
                self.busy = False; self.state = load_state()
                if isinstance(res, Exception):
                    if tag == "up" and not session(): self.user_down = True
                    QMessageBox.warning(self, "sharkwg", str(res))
                elif tag == "up":
                    self.retries = 0; self.last_rotate = time.time()
                    s = session(); notify("VPN connected", s["label"] if s else "")
                self.bg("poll", is_up); return
            if tag == "poll" and not isinstance(res, Exception):
                was = self.connected; self.connected = bool(res)
                if self.connected:
                    self.status.setText("Connected"); self.status.setStyleSheet(f"color:{ACCENT}")
                    if not was or "·" not in self.sub.text(): self.bg("ip", public_ip)
                    s = session(); t = traffic()
                    if s:
                        hop = f" · via {s['hop']}" if s.get("hop") else ""
                        self.live.setText(f"{hms(time.time() - s['start'])}{hop}" + (f" · ↓ {human(t[0])} ↑ {human(t[1])}" if t else ""))
                else:
                    self.live.setText("")
                    if self.paused_until > time.time():
                        self.status.setText("Paused"); self.status.setStyleSheet("color:#d9a400")
                        self.sub.setText("Resumes at " + time.strftime("%H:%M", time.localtime(self.paused_until)))
                    else:
                        self.status.setText("Not connected"); self.status.setStyleSheet("")
                        self.sub.setText("The official Surfshark app is connected" if official_app_up() else "")
                    if was and not self.user_down:
                        notify("VPN disconnected", "The connection dropped.")
                self.update_tray()
                if self.isVisible():
                    self.refresh_home()
                    if was != self.connected: self.redraw_maps()
                else:
                    self._stale = True
                self.watchdog()

    app = QApplication(sys.argv); app.setApplicationName(APP); app.setDesktopFileName(APP)
    app.setQuitOnLastWindowClosed(False)
    srv = single_instance(app, "plus")
    if srv is None: return
    w = Win(); serve_instance(srv, "plus", w)
    if not minimized: w.show()
    sys.exit(app.exec())


if os.name == "nt":
    import sharkwg_win
    sharkwg_win.patch(globals(), "plus")

if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if a != "--minimized"]
    cli(args) if args else gui(minimized="--minimized" in sys.argv)
