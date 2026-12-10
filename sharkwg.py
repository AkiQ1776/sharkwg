#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""SharkWG: unofficial Surfshark WireGuard client (NetworkManager backend + Qt GUI).

Not affiliated with or endorsed by Surfshark.

Linux: NetworkManager. Windows: WireGuard for Windows (sharkwg_win.py).

CLI:  sharkwg                 open GUI
      sharkwg up [query]      connect (query = city/country/code; default: smart)
      sharkwg up dedicated    connect to your dedicated IP (add it in the GUI: ⋮ → Add dedicated IP…)
      sharkwg down            disconnect
      sharkwg status          print status and public IP
      sharkwg list            list locations with load
      sharkwg ping            ping every location, fastest first
      sharkwg speed           speed test through the current route
"""
import json, math, os, re, socket, subprocess, sys, threading, time, urllib.request
from pathlib import Path

APP = "sharkwg"
IFACE = "sharkwg"
CFG = Path.home() / ".config" / APP
CACHE = Path.home() / ".cache" / APP
if os.name == "nt":                     # Windows: %APPDATA% / %LOCALAPPDATA%
    CFG = Path(os.environ["APPDATA"]) / APP
    CACHE = Path(os.environ["LOCALAPPDATA"]) / APP
KEYFILE = CFG / "private.key"
STATE = CFG / "state.json"
CUSTOM = CFG / "configs"          # drop dedicated-IP .conf files here
DEDICATED = CFG / "dedicated"         # dedicated IP WireGuard .conf files
SETTINGS = CFG / "config.json"
API = "https://api.surfshark.com/v4/server/clusters/"
IPAPI = "https://surfshark.com/api/v1/server/user"
ADDRESS = "10.14.0.2/16"
DNS = "162.252.172.57, 149.154.159.92"
ACCENT = "#02bd88"                # default; user-selectable (settings "accent")

for d in (CFG, CACHE, CUSTOM, DEDICATED, CACHE / "flags"):
    d.mkdir(parents=True, exist_ok=True)


# ---------------------------------------------------------------- data
def _get(url, timeout=10):
    req = urllib.request.Request(url, headers={"User-Agent": "sharkwg/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def load_state():
    try:
        return json.loads(STATE.read_text())
    except Exception:
        return {"favorites": [], "recent": [], "last": "smart"}


def save_state(s):
    STATE.write_text(json.dumps(s, indent=1))


DEFAULT_SETTINGS = {
    "exclude_countries": [],   # ISO codes Smart location must skip, e.g. ["US"]
    "icmp_bypass": True,       # send ping (ICMP) outside the tunnel so per-location ping is accurate
}


def _accent(v):
    return v if isinstance(v, str) and re.fullmatch(r"#[0-9a-fA-F]{6}", v) else None


def settings():
    s = dict(DEFAULT_SETTINGS)
    try:
        s.update(json.loads(SETTINGS.read_text()))
    except FileNotFoundError:
        SETTINGS.write_text(json.dumps(DEFAULT_SETTINGS, indent=1))
    return s


def fetch_locations(refresh=False):
    cache = CACHE / "clusters.json"
    data = None
    if refresh or not cache.exists() or time.time() - cache.stat().st_mtime > 6 * 3600:
        try:
            data = {k: json.loads(_get(API + k)) for k in ("generic", "static")}
            cache.write_text(json.dumps(data))
        except Exception:
            data = None
    if data is None and cache.exists():
        data = json.loads(cache.read_text())
    locs = []
    for kind, items in (data or {}).items():
        for x in items:
            if not x.get("pubKey"):
                continue
            locs.append({
                "id": x["connectionName"], "kind": kind,
                "country": x["country"], "cc": x["countryCode"],
                "region": x["region"], "city": x["location"],
                "load": x.get("load", 0), "pub": x["pubKey"],
                "host": x["connectionName"], "virtual": "virtual" in x.get("tags", []),
                "flag": x.get("flagUrl"), "coord": x.get("coordinates") or {},
            })
    for f in sorted(CUSTOM.glob("*.conf")):
        locs.append({"id": "custom:" + f.name, "kind": "custom", "country": "My configs",
                     "cc": "", "region": "Custom", "city": f.stem, "load": 0,
                     "file": str(f), "virtual": False, "flag": None, "coord": {}})
    for f in sorted(DEDICATED.glob("*.conf")):
        locs.append(dedicated_loc(f, locs))
    return locs


OWN = ("custom", "dedicated")       # kinds that come from a user's own .conf file

def ensure_keepalive(text):
    """Surfshark's downloaded configs (dedicated IP included) have no PersistentKeepalive. Behind NAT/CGNAT the
    router forgets the idle UDP mapping and the tunnel stalls for a moment (calls drop and reconnect)."""
    if re.search(r"(?im)^\s*PersistentKeepalive\s*=", text):
        return text
    return re.sub(r"(?im)^(\s*Endpoint\s*=.*)$", r"\1\nPersistentKeepalive = 25", text)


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
    return s + (" (static IP)" if loc["kind"] == "static" else "")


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
    hits = [l for l in locs if q in label(l).lower() or q == l["cc"].lower() or l["id"].lower().startswith(q)]
    hits.sort(key=lambda l: (l["kind"] != "generic", l["load"]))
    return hits[0] if hits else None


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


# ---------------------------------------------------------------- backend
def nm(*args, check=True):
    r = subprocess.run(["nmcli", *args], capture_output=True, text=True)
    if check and r.returncode:
        raise RuntimeError((r.stderr or r.stdout).strip())
    return r.stdout


def open_path(p):
    subprocess.Popen(["xdg-open", str(p)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def official_app_up():
    return Path("/sys/class/net/surfshark_tun").exists()


def is_up():
    return IFACE in nm("-t", "-f", "NAME", "connection", "show", "--active", check=False).split()


def build_conf(loc):
    if loc["kind"] in OWN:
        return ensure_keepalive(Path(loc["file"]).read_text())
    if not KEYFILE.exists():
        raise RuntimeError(f"No private key. Generate one at my.surfshark.com → Manual setup → WireGuard and save it to {KEYFILE}")
    key = KEYFILE.read_text().strip()
    ip = next(a[4][0] for a in socket.getaddrinfo(loc["host"], 51820, socket.AF_INET, socket.SOCK_DGRAM))
    return (f"[Interface]\nAddress = {ADDRESS}\nPrivateKey = {key}\nDNS = {DNS}\n\n"
            f"[Peer]\nPublicKey = {loc['pub']}\nAllowedIPs = 0.0.0.0/0\n"
            f"Endpoint = {ip}:51820\nPersistentKeepalive = 25\n")


def connect(loc):
    if official_app_up():
        raise RuntimeError("The official Surfshark app is connected. Quit it first.")
    conf = build_conf(loc)                       # resolve before tearing down
    run = Path(os.environ.get("XDG_RUNTIME_DIR", "/tmp")) / APP
    run.mkdir(mode=0o700, exist_ok=True)
    f = run / f"{IFACE}.conf"
    f.touch(mode=0o600)
    f.write_text(conf)
    try:
        nm("connection", "delete", IFACE, check=False)
        nm("connection", "import", "type", "wireguard", "file", str(f))
    finally:
        f.unlink(missing_ok=True)
    nm("connection", "modify", IFACE, "connection.autoconnect", "no",
       "ipv4.dns-priority", "-100", "ipv4.dns-search", "~.", "ipv6.method", "disabled",
       *(["ipv4.routing-rules", "priority 31000 ipproto 1 table 254"]   # ICMP skips the tunnel
         if settings()["icmp_bypass"] else []))
    nm("connection", "up", IFACE)
    s = load_state()
    s["last"] = loc["id"]
    s["recent"] = ([loc["id"]] + [r for r in s["recent"] if r != loc["id"]])[:4]
    save_state(s)


def disconnect():
    nm("connection", "down", IFACE, check=False)
    nm("connection", "delete", IFACE, check=False)


def public_ip():
    try:
        return json.loads(_get(IPAPI, 6))
    except Exception:
        return None


def ping_one(loc):
    host = loc.get("host")
    if loc["kind"] in OWN:
        import re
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
    with ThreadPoolExecutor(40) as ex:
        res = dict(zip([l["id"] for l in locs], ex.map(ping_one, locs)))
    (CACHE / "ping.json").write_text(json.dumps({"t": time.time(), "ms": res}))
    return res


def cached_pings():
    try:
        return json.loads((CACHE / "ping.json").read_text())
    except Exception:
        return {"t": 0, "ms": {}}


def speedtest():
    """(ping ms to the VPN server, down Mbps, up Mbps); throughput via Cloudflare through the tunnel."""
    base = "https://speed.cloudflare.com/"
    cur = find(fetch_locations(), load_state().get("last", "smart")) if is_up() else None
    lat = ping_one(cur) if cur else None
    if lat is None:
        r = subprocess.run(["ping", "-n", "-q", "-c", "5", "-i", "0.2", "-W", "1", "1.1.1.1"], capture_output=True, text=True)
        lat = round(float(r.stdout.rsplit("=", 1)[1].split("/")[1])) if "=" in r.stdout else 0
    def curl(*a):
        r = subprocess.run(["curl", "-s", "-o", "/dev/null", "-A", "sharkwg/1.0", "--max-time", "12",
                            "-w", "%{speed_download} %{speed_upload}", *a], capture_output=True, text=True)
        return [float(x) for x in r.stdout.split()]
    down = curl(base + "__down?bytes=25000000")[0] * 8 / 1e6
    up = subprocess.run(["sh", "-c", "head -c 25000000 /dev/urandom | curl -s -o /dev/null -A sharkwg/1.0 "
                         "--max-time 12 -w '%{speed_upload}' --data-binary @- " + base + "__up"],
                        capture_output=True, text=True).stdout
    up = float(up or 0) * 8 / 1e6
    return lat, round(down, 1), round(up, 1)


# ---------------------------------------------------------------- CLI
def cli(argv):
    cmd = argv[0]
    if cmd == "list":
        for l in sorted(fetch_locations(), key=label):
            print(f"{l['id']:40} {label(l):45} load {l['load']}")
    elif cmd == "up":
        locs = fetch_locations()
        l = find(locs, " ".join(argv[1:]) or load_state().get("last", "smart"))
        if not l:
            sys.exit("No matching location")
        print("Connecting to", label(l)); connect(l)
        time.sleep(1.5); print(public_ip())
    elif cmd == "down":
        disconnect(); print("Disconnected")
    elif cmd == "ping":
        locs = fetch_locations(); ms = ping_all(locs)
        for l in sorted(locs, key=lambda l: ms.get(l["id"]) or 9999):
            print(f"{str(ms.get(l['id']) or '-'):>5} ms  load {l['load']:>3}%  {label(l)}")
    elif cmd == "speed":
        p, d, u = speedtest(); print(f"ping {p} ms  down {d} Mbps  up {u} Mbps")
    elif cmd == "status":
        print("connected" if is_up() else "disconnected", "·", fmt_ip(public_ip()))
    else:
        print(__doc__)
        if cmd not in ("help", "-h", "--help"): sys.exit(f"unknown command: {cmd}")


# ---------------------------------------------------------------- GUI
def single_instance(app, edition):
    """One SharkWG window at a time (lite OR plus). A second launch of the same edition raises the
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
            QMessageBox.warning(None, "SharkWG Lite", f"SharkWG {other.title()} is already running.\n"
                                f"Quit it from its tray icon before opening SharkWG {edition.title()}.")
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


def gui():
    global ACCENT
    ACCENT = _accent(settings().get("accent")) or ACCENT
    from PySide6.QtCore import Qt, QObject, Signal, QTimer, QSize
    from PySide6.QtGui import QIcon, QPixmap, QPainter, QColor, QAction, QFont
    from PySide6.QtWidgets import (QApplication, QWidget, QVBoxLayout, QHBoxLayout, QPushButton,
        QLabel, QStackedWidget, QLineEdit, QTreeWidget, QTreeWidgetItem, QSystemTrayIcon, QMenu,
        QMessageBox, QHeaderView)

    class Bus(QObject):
        done = Signal(str, object)    # tag, result/exception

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
    QPushButton#power {{ border-radius:70px; font-size:52px; color:white; }}
    QPushButton#loc {{ background:#1f2228; border:1px solid #2c3038; border-radius:10px;
                      padding:12px; text-align:left; font-size:14px; }}
    QPushButton#loc:hover, QPushButton#chip:hover {{ border-color:{ACCENT}; }}
    QPushButton#chip {{ background:#1f2228; border:1px solid #2c3038; border-radius:14px; padding:6px 10px; }}
    QPushButton#flat {{ background:transparent; border:none; font-size:18px; padding:4px 8px; }}
    QLineEdit {{ background:#1f2228; border:1px solid #2c3038; border-radius:8px; padding:8px; }}
    QLineEdit:focus {{ border-color:{ACCENT}; }}
    QTreeWidget {{ background:#14161a; border:none; }}
    QTreeWidget::item {{ padding:5px; }}
    QTreeWidget::item:selected {{ background:#22352f; }}
    QLabel#status {{ font-size:22px; font-weight:600; }}
    QLabel#sub {{ color:#9aa0a6; }}
    QMenu {{ background:#1f2228; border:1px solid #2c3038; }}
    QMenu::item:selected {{ background:#22352f; }}
    """
    CSS = make_css()

    class Win(QWidget):
        def __init__(self):
            super().__init__()
            self.setWindowTitle("SharkWG Lite"); self.setMinimumSize(360, 600); self.resize(440, 720)
            self.setStyleSheet(CSS); self.setWindowIcon(dot_icon(ACCENT))
            self.bus = Bus(); self.bus.done.connect(self.on_done)
            self.state = load_state(); self.locs = fetch_locations(); self.busy = False
            self.connected = False; self.icons = {}; self.pings = cached_pings()["ms"]
            self.stack = QStackedWidget(); lay = QVBoxLayout(self); lay.setContentsMargins(0, 0, 0, 0)
            lay.addWidget(self.stack)
            self.build_home(); self.build_picker(); self.build_tray()
            self.timer = QTimer(self, timeout=self.poll); self.timer.start(3000)
            self.bg("refresh", lambda: fetch_locations(refresh=True))
            self.poll(); self.bg("flags", self.load_flags)

        # -- helpers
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
            return find(self.locs, self.state.get("last", "smart")) if self.state.get("last") != "smart" else None

        # -- home page
        def build_home(self):
            w = QWidget(); v = QVBoxLayout(w); v.setContentsMargins(24, 16, 24, 24)
            top = QHBoxLayout(); t = QLabel("<b>Shark</b>WG <span style='color:#9aa0a6'>Lite</span>"); t.setStyleSheet("font-size:16px")
            menu_btn = QPushButton("⋮", objectName="flat"); m = QMenu(self)
            m.addAction("Refresh locations", lambda: self.bg("refresh", lambda: fetch_locations(refresh=True)))
            m.addAction("Add dedicated IP…", self.add_dedicated)
            m.addAction("Accent color…", self.pick_accent)
            m.addAction("Open configs folder", lambda: open_path(CUSTOM))
            m.addAction("Edit settings", lambda: (settings(), open_path(SETTINGS)))
            m.addAction("Quit", self.quit); menu_btn.setMenu(m)
            top.addWidget(t); top.addStretch(); top.addWidget(menu_btn); v.addLayout(top)
            v.addSpacing(30)
            self.power = QPushButton("⏻", objectName="power"); self.power.setFixedSize(140, 140)
            self.power.setCursor(Qt.PointingHandCursor); self.power.clicked.connect(self.toggle)
            v.addWidget(self.power, 0, Qt.AlignHCenter); v.addSpacing(18)
            self.status = QLabel("Not connected", objectName="status", alignment=Qt.AlignCenter)
            self.sub = QLabel("", objectName="sub", alignment=Qt.AlignCenter)
            self.sub.setWordWrap(True)
            v.addWidget(self.status); v.addWidget(self.sub); v.addSpacing(8)
            self.speedbtn = QPushButton("Run speed test", objectName="chip")
            self.speedbtn.clicked.connect(self.run_speed)
            self.speedlbl = QLabel("", objectName="sub", alignment=Qt.AlignCenter); self.speedlbl.setWordWrap(True)
            v.addWidget(self.speedbtn, 0, Qt.AlignHCenter); v.addWidget(self.speedlbl); v.addStretch()
            v.addWidget(QLabel("Selected location", objectName="sub"))
            self.locbtn = QPushButton(objectName="loc"); self.locbtn.setMinimumHeight(56)
            bl = QHBoxLayout(self.locbtn); bl.setContentsMargins(12, 6, 12, 6)
            self.locflag = QLabel(); self.loctext = QLabel(); self.loctext.setWordWrap(True)
            for lb in (self.locflag, self.loctext):
                lb.setAttribute(Qt.WA_TransparentForMouseEvents); lb.setStyleSheet("background:transparent")
            bl.addWidget(self.locflag); bl.addWidget(self.loctext, 1); arrow = QLabel("›")
            arrow.setAttribute(Qt.WA_TransparentForMouseEvents); arrow.setStyleSheet("background:transparent;font-size:18px")
            bl.addWidget(arrow)
            self.locbtn.setCursor(Qt.PointingHandCursor)
            self.locbtn.clicked.connect(self.open_picker)
            v.addWidget(self.locbtn); v.addSpacing(10)
            v.addWidget(QLabel("Dedicated IP", objectName="sub"))
            self.dipbox = QVBoxLayout(); v.addLayout(self.dipbox)
            v.addWidget(QLabel("Recent", objectName="sub"))
            self.chips = QVBoxLayout(); v.addLayout(self.chips)
            self.stack.addWidget(w); self.refresh_home()

        def refresh_home(self):
            sel = self.selected()
            shown = sel or smart(self.locs, self.pings)
            txt = label(sel) if sel else f"Smart location: {label(shown) if shown else '…'}"
            if shown and self.pings.get(shown["id"]): txt += f"  ·  {self.pings[shown['id']]} ms"
            self.loctext.setText(txt)
            self.locflag.setPixmap(self.icon_for(shown).pixmap(28, 20))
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
            while self.chips.count():
                it = self.chips.takeAt(0)
                if it.widget(): it.widget().deleteLater()
            for rid in self.state.get("recent", []):
                l = find(self.locs, rid)
                if not l: continue
                b = QPushButton(label(l), objectName="chip"); b.setIcon(self.icon_for(l))
                b.setStyleSheet("text-align:left")
                b.setToolTip(label(l)); b.clicked.connect(lambda _=0, l=l: self.go(l))
                self.chips.addWidget(b)

            color = ACCENT if self.connected else ("#d9a400" if self.busy else "#3a3f47")
            self.power.setStyleSheet(f"background:{color};")

        # -- picker page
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
            self.tree.headerItem().setToolTip(1, "Round-trip time from your PC to the server (lower = snappier)")
            self.tree.headerItem().setToolTip(2, "How busy the server is right now (lower = more free bandwidth)")
            self.tree.setIconSize(QSize(24, 16)); self.tree.setIndentation(14)
            self.tree.setTextElideMode(Qt.ElideNone)
            hd = self.tree.header(); hd.setStretchLastSection(False)
            hd.setSectionResizeMode(0, QHeaderView.Stretch); hd.setMinimumSectionSize(40)
            for c in (1, 2, 3): hd.setSectionResizeMode(c, QHeaderView.ResizeToContents)
            self.sort = None; hd.setSectionsClickable(True); hd.sectionClicked.connect(self.header_click)
            self.tree.headerItem().setToolTip(0, "Click Ping or Load to sort (click again to flip); click Location for the grouped view")
            self.tree.itemClicked.connect(self.tree_click)
            v.addWidget(self.tree)
            self.pinginfo = QLabel("", objectName="sub"); self.pinginfo.setWordWrap(True)
            v.addWidget(self.pinginfo)
            v.addWidget(QLabel("Click a location to connect · ☆ to favorite · Load = how busy the server is",
                               objectName="sub", wordWrap=True))
            self.stack.addWidget(w)

        def add_loc(self, parent, l):
            it = QTreeWidgetItem(parent, [label(l) if parent.text(0) in ("★ Favorites", "Recommended") else
                                          (l["city"] + (" (static IP)" if l["kind"] == "static" else "")),
                                          f"{self.pings[l['id']]} ms" if self.pings.get(l["id"]) else "–",
                                          f"{l['load']}%" if l["kind"] not in OWN else "",
                                          "★" if l["id"] in self.state["favorites"] else "☆"])
            it.setIcon(0, self.icon_for(l)); it.setData(0, Qt.UserRole, l["id"]); it.setToolTip(0, label(l))
            ms = self.pings.get(l["id"])
            it.setForeground(1, QColor(ACCENT if ms and ms < 150 else "#d9a400" if ms and ms < 250 else "#c0504d"))
            it.setForeground(3, QColor(ACCENT)); it.setForeground(2, QColor("#9aa0a6"))
            return it

        def fill_tree(self):
            q = self.search.text().lower().strip(); self.tree.clear()
            match = [l for l in self.locs if not q or q in label(l).lower() or q == l["cc"].lower()]
            if self.sort:
                col, asc = self.sort
                key = (lambda l: self.pings.get(l["id"]) or 99999) if col == 1 else (lambda l: l["load"])
                pool = [l for l in match if l["kind"] not in OWN or col == 1]
                for l in sorted(pool, key=key, reverse=not asc):
                    it = self.add_loc(self.tree.invisibleRootItem(), l); it.setText(0, label(l))
                return
            def group(name):
                g = QTreeWidgetItem(self.tree, [name]); f = g.font(0); f.setBold(True); g.setFont(0, f)
                g.setFlags(Qt.ItemIsEnabled); return g
            ded = [l for l in match if l["kind"] == "dedicated"]
            if ded or not q:
                g = group("Dedicated IP"); g.setExpanded(True)
                for l in ded: self.add_loc(g, l)
                if not ded:
                    a = QTreeWidgetItem(g, ["＋ Add your dedicated IP…"]); a.setData(0, Qt.UserRole, "add-dedicated")
                    a.setForeground(0, QColor(ACCENT))
            if not q:
                g = group("Recommended")
                sm = QTreeWidgetItem(g, ["Smart location", "", "", ""]); sm.setData(0, Qt.UserRole, "smart")
                sm.setIcon(0, QIcon.fromTheme("starred"))
                ex = {c.upper() for c in settings()["exclude_countries"]}
                for l in sorted([l for l in self.locs if l["kind"] == "generic" and not l["virtual"]
                                 and l["cc"] not in ex and self.pings.get(l["id"])],
                                key=lambda l: self.pings[l["id"]])[:5]:
                    self.add_loc(g, l)
                g.setExpanded(True)
            favs = [l for l in match if l["id"] in self.state["favorites"]]
            if favs:
                g = group("★ Favorites")
                for l in favs: self.add_loc(g, l)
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
                        it = self.add_loc(g, ls[0]); it.setText(0, label(ls[0]))
                    else:
                        c = QTreeWidgetItem(g, [country]); c.setIcon(0, self.icon_for(ls[0]))
                        c.setFlags(Qt.ItemIsEnabled); c.setExpanded(bool(q))
                        for l in ls: self.add_loc(c, l)

        def header_click(self, col):
            if col in (1, 2):
                self.sort = (col, not self.sort[1]) if self.sort and self.sort[0] == col else (col, True)
            elif col == 0:
                self.sort = None
            names = ["Location", "Ping", "Load", "★"]
            if self.sort: names[self.sort[0]] += " ▲" if self.sort[1] else " ▼"
            self.tree.setHeaderLabels(names); self.fill_tree()

        def add_dedicated(self):
            from PySide6.QtWidgets import QFileDialog, QMessageBox
            QMessageBox.information(self, "Add dedicated IP",
                "SharkWG connects to your dedicated IP with its WireGuard config file:\n\n"
                "1. Open my.surfshark.com → VPN → Manual setup → WireGuard.\n"
                "2. Choose your Dedicated IP as the location and download the .conf file.\n"
                "3. Select that file in the next window.\n\n"
                "It shows up under \"Dedicated IP\" at the top of the location list.")
            p, _ = QFileDialog.getOpenFileName(self, "Dedicated IP WireGuard config", str(Path.home() / "Downloads"),
                                               "WireGuard config (*.conf)")
            if not p: return
            t = Path(p).read_text(errors="replace")
            if not all(k in t for k in ("[Interface]", "PrivateKey", "[Peer]", "Endpoint")):
                QMessageBox.warning(self, "SharkWG Lite", "That file isn't a WireGuard config."); return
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
                self.state["last"] = "smart"; save_state(self.state)
                self.go(smart(self.locs, self.pings))
            else:
                self.go(find(self.locs, lid))

        def open_picker(self):
            self.fill_tree(); self.stack.setCurrentIndex(1); self.search.setFocus()
            if time.time() - cached_pings()["t"] > 600: self.run_ping()
            else: self.show_ping_age()

        def show_ping_age(self):
            age = int((time.time() - cached_pings()["t"]) / 60)
            how = "direct from your PC" if settings()["icmp_bypass"] or not self.connected else "through the VPN (icmp_bypass is off)"
            self.pinginfo.setText(f"Pings measured {age} min ago, {how}.")

        def run_ping(self):
            self.pingbtn.setEnabled(False); self.pinginfo.setText("Pinging all locations…")
            self.bg("ping", lambda: ping_all(self.locs))

        def run_speed(self):
            self.speedbtn.setEnabled(False); self.speedlbl.setText("Testing… (about 20 s)")
            self.bg("speed", speedtest)

        # -- tray
        def build_tray(self):
            self.tray = QSystemTrayIcon(dot_icon("#3a3f47"), self)
            m = QMenu(); self.tray_toggle = QAction("Connect", self, triggered=self.toggle)
            m.addAction(self.tray_toggle); self.recent_menu = m.addMenu("Recent servers")
            m.addAction("Show", self.showNormal)
            m.addSeparator(); m.addAction("Quit", self.quit)
            self.tray.setContextMenu(m)
            self.tray.activated.connect(lambda r: self.setVisible(not self.isVisible())
                                        if r == QSystemTrayIcon.Trigger else None)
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
            self.tray.setToolTip("SharkWG Lite – " + (f"connected to {label(cur)}" if self.connected and cur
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
            st = settings(); st["accent"] = ACCENT; SETTINGS.write_text(json.dumps(st, indent=1))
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

        def quit(self):
            self.tray.hide(); QApplication.quit()

        # -- actions
        def toggle(self):
            if self.busy: return
            if self.connected:
                self.set_busy("Disconnecting…"); self.bg("down", disconnect)
            else:
                self.go(self.selected() or smart(self.locs, self.pings))

        def go(self, loc):
            if self.busy or not loc: return
            self.set_busy(f"Connecting to {label(loc)}…"); self.bg("up", lambda: connect(loc))

        def set_busy(self, text):
            self.busy = True; self.status.setText(text.split(" to ")[0] if " to " in text else text)
            self.sub.setText(text.split(" to ", 1)[1].rstrip("…") if " to " in text else ""); self.refresh_home()

        def poll(self):
            if not self.busy: self.bg("poll", is_up)

        def on_done(self, tag, res):
            if tag == "flags" and isinstance(res, dict):
                self.icons = {cc: QIcon(p) for cc, p in res.items()}; self.refresh_home(); return
            if tag == "refresh" and isinstance(res, list) and res:
                self.locs = res; self.refresh_home(); return
            if tag == "ping":
                self.pingbtn.setEnabled(True)
                if isinstance(res, dict): self.pings = res; self.fill_tree(); self.refresh_home(); self.show_ping_age()
                else: self.pinginfo.setText(f"Ping failed: {res}")
                return
            if tag == "speed":
                self.speedbtn.setEnabled(True)
                self.speedlbl.setText(f"Ping {res[0]} ms · ↓ {res[1]} Mbps · ↑ {res[2]} Mbps"
                                      + ("" if self.connected else "  (VPN off)")
                                      if isinstance(res, tuple) else f"Speed test failed: {res}")
                return
            if tag == "ip":
                if self.connected and isinstance(res, dict):
                    self.sub.setText(f"{res.get('city')}, {res.get('country')} · {res.get('ip')}")
                return
            if tag in ("up", "down"):
                self.busy = False; self.state = load_state()
                if isinstance(res, Exception):
                    QMessageBox.warning(self, "SharkWG Lite", str(res))
                self.bg("poll", is_up); return
            if tag == "poll" and not isinstance(res, Exception):
                was = self.connected; self.connected = bool(res)
                if self.connected:
                    self.status.setText("Connected"); self.status.setStyleSheet(f"color:{ACCENT}")
                    if not was or not self.sub.text() or "·" not in self.sub.text():
                        self.bg("ip", public_ip)
                else:
                    self.status.setText("Not connected"); self.status.setStyleSheet("")
                    self.sub.setText("Surfshark app is connected" if official_app_up() else "")
                self.update_tray()
                self.refresh_home()

    app = QApplication(sys.argv); app.setApplicationName(APP); app.setDesktopFileName(APP)
    app.setQuitOnLastWindowClosed(False)
    srv = single_instance(app, "lite")
    if srv is None: return
    w = Win(); serve_instance(srv, "lite", w); w.show(); sys.exit(app.exec())


if os.name == "nt":
    import sharkwg_win
    sharkwg_win.patch(globals(), "lite")

if __name__ == "__main__":
    cli(sys.argv[1:]) if len(sys.argv) > 1 else gui()
