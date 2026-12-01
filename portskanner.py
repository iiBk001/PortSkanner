"""
PortSkanner 3.0  -  exposed ports discovery (cyber ops UI)

Tabs:
  Scan       - multithreaded TCP scan of one host or a whole range (192.168.1.0/24)
               with OPEN / FILTERED / CLOSED status, live stats and CSV export
  Listening  - what listens on THIS PC, which program owns it, and whether it is
               exposed to the network (0.0.0.0) or localhost only
  Firewall   - block / unblock inbound TCP ports with Windows Firewall (needs admin)
  History    - every finished scan is saved; reload one or compare two

Install:  python -m pip install customtkinter psutil     (psutil is optional)
Only scan networks you own or have permission to test.
"""
import csv
import ctypes
import datetime
import ipaddress
import json
import itertools
import os
import queue
import re
import socket
import subprocess
import sys
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from tkinter import font as tkfont

import customtkinter as ctk

try:
    import psutil
except ImportError:
    psutil = None

# ------------------------------------------------------------------ config ---
FROZEN = getattr(sys, "frozen", False)          # True inside the PyInstaller .exe
APP_DIR = os.path.dirname(sys.executable if FROZEN else os.path.abspath(__file__))
RES_DIR = getattr(sys, "_MEIPASS", APP_DIR)     # bundled files (icon) live here when frozen
SCAN_DIR = os.path.join(APP_DIR, "scans")
ICON_PATH = os.path.join(RES_DIR, "shield.ico")
UI_SETTINGS_PATH = os.path.join(APP_DIR, "portskanner_ui.json")
RULE_PREFIX = "PortSkanner Block"
LEGACY_PREFIX = "PortChecker Block"   # rules made by older versions
UI_SCALE = 1.0               # raise (e.g. 1.25) on high-DPI screens
MAX_HOSTS = 1024             # largest range allowed (/22)
MAX_EXTRA_ROWS = 2000        # cap on FILTERED/CLOSED rows shown in the table

COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 123, 135, 139, 161, 443, 445, 500,
                1723, 3074, 3306, 3389, 4500, 5000, 5001, 5432, 5900, 8053, 8080,
                27015, 27036, 32400, 50000]
CRITICAL_PORTS = {53, 80, 123, 135, 139, 443, 445, 3389}

SERVICE_NAMES = {21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
                 110: "pop3", 123: "ntp", 135: "msrpc", 139: "netbios", 161: "snmp",
                 443: "https", 445: "smb", 500: "ike", 1723: "pptp", 3306: "mysql",
                 3389: "rdp", 5432: "postgres", 5900: "vnc", 8080: "http-alt",
                 88: "kerberos", 389: "ldap", 554: "rtsp", 593: "rpc-http", 636: "ldaps",
                 1433: "mssql", 1521: "oracle", 1883: "mqtt", 3000: "dev-http",
                 3268: "global-catalog", 3478: "stun", 5985: "winrm", 5986: "winrm-https",
                 6379: "redis", 8443: "https-alt", 8883: "mqtt-tls", 9200: "elasticsearch",
                 11211: "memcached", 25565: "minecraft", 27017: "mongodb",
                 34567: "dvr", 37777: "dahua-dvr"}

# Port profiles for the PORT PROFILE dropdown (None = special handling).
PORT_PROFILES = {
    "Common": None,     # filled with COMMON_PORTS below
    "Web": [80, 443, 3000, 5000, 8000, 8008, 8080, 8443, 8888, 9000],
    "Databases": [1433, 1521, 3306, 5432, 5984, 6379, 9042, 9200, 11211, 27017],
    "Remote access": [22, 23, 2222, 3389, 4899, 5800, 5900, 5938, 5985, 5986],
    "Windows / SMB": [88, 135, 139, 389, 445, 464, 593, 636, 3268, 3389, 5985, 5986],
    "Gaming": [3074, 3478, 3479, 3480, 6112, 7777, 25565, 27015, 27016, 27036],
    "IoT / cameras": [23, 80, 443, 554, 1883, 8000, 8080, 8554, 8883, 34567, 37777, 49152],
    "All (1-65535)": None,
    "Custom": None,
}

# Theme palettes (dark = cyber ops canvas, light = same layout on paper white).
# apply_palette() copies one of these into module globals before the UI is built.
THEMES = {
    "dark": dict(
        BG="#0A0D12", SURFACE="#0D1117", PANEL="#10151C", PANEL_HEAD="#141A22",
        ROW_ALT="#0E131A", HOVER="#141B24", INPUT="#0B0F15", CHIP="#121821",
        BORDER="#1F2733", BORDER_HI="#2A3442",
        FG="#E6EDF3", MUTED="#9AA6B5", SOFT="#C9D3DE", DIM="#6B7685",
        ACCENT="#22D3EE", ACCENT_HOV="#67E8F9", ON_ACCENT="#031318",
        ACCENT_TEXT="#67E8F9", NAV_SEL="#0B2730", ROW_SEL="#0F2A33",
        SEG_SEL="#0E3A47", SEG_SEL_HOV="#124A59",
        OPEN_C="#34D399", FILTER_C="#FBBF24", RISK_C="#FB7185",
        DANGER="#E11D48", DANGER_HOV="#BE123C", DANGER_GHOST="#2A1219", ON_DANGER="#FFFFFF",
        AMBER_BG="#1F1A0E", AMBER_BORDER="#4A3A12", RISK_BG="#24121A", RISK_BORDER="#5A1E2E",
        GHOST_HOV="#1B2230", PRIMARY_DIS="#0B4A55", KBD="#161C25", PULSE_DIM="#0E7490",
        MENU="#1F2733", MENU_BTN="#2A3442", KNOB_HOV="#FFFFFF"),
    "light": dict(
        BG="#F4F6F9", SURFACE="#FFFFFF", PANEL="#FFFFFF", PANEL_HEAD="#F0F3F7",
        ROW_ALT="#F7F9FB", HOVER="#EDF1F5", INPUT="#F8FAFC", CHIP="#F1F4F8",
        BORDER="#DAE0E8", BORDER_HI="#C3CCD7",
        FG="#0F172A", MUTED="#556171", SOFT="#334155", DIM="#8A94A3",
        ACCENT="#0E7490", ACCENT_HOV="#155E75", ON_ACCENT="#FFFFFF",
        ACCENT_TEXT="#0E7490", NAV_SEL="#E0F2F6", ROW_SEL="#D5EDF3",
        SEG_SEL="#CDE9F0", SEG_SEL_HOV="#BBE0EA",
        OPEN_C="#047857", FILTER_C="#A15C07", RISK_C="#BE123C",
        DANGER="#E11D48", DANGER_HOV="#BE123C", DANGER_GHOST="#FDECEF", ON_DANGER="#FFFFFF",
        AMBER_BG="#FFF7E6", AMBER_BORDER="#F1D59C", RISK_BG="#FFF1F3", RISK_BORDER="#F5C2CB",
        GHOST_HOV="#EDF1F5", PRIMARY_DIS="#9CC9D4", KBD="#EEF2F6", PULSE_DIM="#67B7C9",
        MENU="#EEF2F6", MENU_BTN="#DAE0E8", KNOB_HOV="#FFFFFF"),
}


def apply_palette(name):
    globals().update(THEMES[name])


apply_palette("dark")
VERSION = "3.1"

# Ports that are risky to leave open, with a one-line reason for the details panel.
RISK_NOTES = {
    21: "FTP sends usernames and passwords in clear text. Prefer SFTP.",
    23: "Telnet sends everything, including passwords, in clear text.",
    135: "MS-RPC endpoint mapper. Keep it inside the local network.",
    139: "NetBIOS session service (legacy file sharing). Common attack target.",
    161: "SNMP can leak device and network details if community strings are weak.",
    445: "SMB file sharing. A favourite worm target - never expose it to the internet.",
    3306: "MySQL database. Databases should not be reachable from other devices.",
    3389: "Remote Desktop. Brute-force target - restrict it to a VPN or trusted hosts.",
    5432: "PostgreSQL database. Databases should not be reachable from other devices.",
    5900: "VNC remote control. Often weakly protected - restrict access.",
    554: "RTSP camera stream. May show live video to anyone without a password.",
    1433: "Microsoft SQL Server. Databases should not be reachable from other devices.",
    1521: "Oracle database. Databases should not be reachable from other devices.",
    1883: "MQTT without TLS. IoT messages and commands travel in clear text.",
    5985: "WinRM remote management. Restrict it to admins on trusted hosts.",
    6379: "Redis often runs without a password - exposed instances get taken over.",
    9200: "Elasticsearch has no login by default - data can be read or wiped.",
    11211: "Memcached has no authentication and is abused for DDoS amplification.",
    27017: "MongoDB. Exposed instances are routinely wiped and held for ransom.",
    34567: "Cheap DVR/NVR service with well-known default-password flaws.",
    37777: "Dahua DVR/camera service. A frequent target of IoT botnets.",
}
HIGH_RISK = set(RISK_NOTES)



# ----------------------------------------------------------------- helpers ---
def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def get_private_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))   # UDP connect: nothing is actually sent
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def parse_ports(text):
    """'80, 443, 8000-8100' -> sorted list of ints. Raises ValueError."""
    ports = set()
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        m = re.fullmatch(r"(\d+)(?:\s*-\s*(\d+))?", part)
        if not m:
            raise ValueError(f"Invalid port entry: {part!r}")
        lo, hi = int(m.group(1)), int(m.group(2) or m.group(1))
        if not 1 <= lo <= hi <= 65535:
            raise ValueError(f"Ports must be between 1 and 65535: {part!r}")
        ports.update(range(lo, hi + 1))
    if not ports:
        raise ValueError("Enter at least one port.")
    return sorted(ports)


def parse_targets(text):
    """'192.168.1.5' or '192.168.1.0/24' -> list of address strings."""
    text = text.strip()
    try:
        if "/" in text:
            net = ipaddress.ip_network(text, strict=False)
        else:
            return [str(ipaddress.ip_address(text))]
    except ValueError:
        raise ValueError(f"Invalid target: {text!r}\nUse an IP (192.168.1.5) or a range (192.168.1.0/24).") from None
    if net.version != 4:
        raise ValueError("Only IPv4 ranges are supported.")
    if net.num_addresses > MAX_HOSTS:
        raise ValueError(f"Range too large (max {MAX_HOSTS} addresses, i.e. /22).")
    return [str(h) for h in net.hosts()] or [str(net.network_address)]


def probe(ip, port, timeout):
    """OPEN = connected, CLOSED = actively refused, FILTERED = no answer/blocked."""
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return "OPEN"
    except ConnectionRefusedError:
        return "CLOSED"
    except OSError:
        return "FILTERED"


def service_name(port):
    if port in SERVICE_NAMES:
        return SERVICE_NAMES[port]
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "ephemeral" if port >= 49152 else "unknown"


def exposure(addr):
    if addr in ("0.0.0.0", "::"):
        return "ALL interfaces"
    if addr.startswith("127.") or addr == "::1":
        return "localhost only"
    return f"interface {addr}"


def netsh(*args):
    """Run netsh without a shell, so typed input can never inject commands."""
    try:
        r = subprocess.run(["netsh", "advfirewall", "firewall", *args],
                           capture_output=True, text=True, timeout=30)
        return (r.stdout + r.stderr).strip()
    except (OSError, subprocess.TimeoutExpired) as e:
        return f"Error: {e}"


def listening_ports():
    """Set of (port, address, process_name, pid)."""
    rows = set()
    if psutil:
        for c in psutil.net_connections(kind="tcp"):
            if c.status == psutil.CONN_LISTEN and c.laddr:
                name = "?"
                if c.pid:
                    try:
                        name = psutil.Process(c.pid).name()
                    except psutil.Error:
                        pass
                rows.add((c.laddr.port, c.laddr.ip, name, c.pid or 0))
        return rows
    out = subprocess.run(["netstat", "-ano", "-p", "TCP"], capture_output=True,
                         text=True, timeout=30).stdout
    for line in out.splitlines():
        p = line.split()
        if len(p) >= 5 and p[0] == "TCP" and p[3].upper() == "LISTENING":
            addr, _, port = p[1].rpartition(":")
            rows.add((int(port), addr.strip("[]"), "?", int(p[4])))
    return rows


# ------------------------------------------------------------- scan engine ---
class ScanEngine:
    """GUI-free scanner. run() blocks; other threads may read the counters."""

    def __init__(self, targets, ports, timeout, nthreads, show_other, on_row):
        self.targets, self.ports = targets, ports
        self.timeout, self.show_other, self.on_row = timeout, show_other, on_row
        self.total = len(targets) * len(ports)
        self.nthreads = max(1, min(nthreads, self.total))
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.done = self.active = self.extra = 0
        self.counts = {"OPEN": 0, "FILTERED": 0, "CLOSED": 0}
        self.open_found = []

    def run(self):
        work = iter(itertools.product(self.targets, self.ports))
        feed_lock = threading.Lock()

        def worker():
            while not self.stop.is_set():
                with feed_lock:
                    item = next(work, None)
                if item is None:
                    return
                host, port = item
                with self.lock:
                    self.active += 1
                status = probe(host, port, self.timeout)
                with self.lock:
                    self.active -= 1
                    self.done += 1
                    self.counts[status] += 1
                    emit = status == "OPEN"
                    if status == "OPEN":
                        self.open_found.append((host, port))
                    elif self.show_other and self.extra < MAX_EXTRA_ROWS:
                        self.extra += 1
                        emit = True
                if emit:
                    self.on_row(host, port, status)

        threads = [threading.Thread(target=worker, daemon=True) for _ in range(self.nthreads)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()


def compress_ports(ports):
    """[80, 443, 8000, 8001, 8002] -> '80,443,8000-8002'."""
    out, start, prev = [], None, None
    for p in sorted(ports):
        if start is not None and p == prev + 1:
            prev = p
            continue
        if start is not None:
            out.append(str(start) if start == prev else f"{start}-{prev}")
        start = prev = p
    if start is not None:
        out.append(str(start) if start == prev else f"{start}-{prev}")
    return ",".join(out)


COMMON_SPEC = compress_ports(COMMON_PORTS)
PORT_PROFILES["Common"] = sorted(COMMON_PORTS)


def profile_for_spec(spec):
    """Saved port spec -> profile name ('Custom' if it matches no preset)."""
    if spec == "1-65535":
        return "All (1-65535)"
    for name, ports in PORT_PROFILES.items():
        if ports and compress_ports(ports) == spec:
            return name
    return "Custom"


def ports_label(spec, count):
    if not spec:
        return "Older save"
    name = profile_for_spec(spec).replace(" (1-65535)", "")
    return f"{name} · {count:,} ports" if count else name


def animations_enabled():
    """False when Windows 'Show animations' is off (the OS reduced-motion setting)."""
    try:
        val = ctypes.c_int(1)
        ctypes.windll.user32.SystemParametersInfoW(0x1042, 0, ctypes.byref(val), 0)
        return bool(val.value)
    except Exception:
        return True


class FieldError(ValueError):
    """A validation error tied to the form field that caused it."""

    def __init__(self, widget, message):
        super().__init__(message)
        self.widget = widget


# --------------------------------------------------------------------- app ---
PAGES = (("Scan", "⌕"), ("Listening", "◎"), ("Firewall", "▣"), ("History", "≡"))
STATUS_MARK = {"OPEN": "●  OPEN", "FILTERED": "◐  FILTERED", "CLOSED": "○  CLOSED"}


class App(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("PortSkanner")
        sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
        w, h = min(1280, sw - 40), min(900, sh - 100)
        self.geometry(f"{w}x{h}+{max(0, (sw - w) // 2)}+{max(0, (sh - h) // 2 - 30)}")
        self.minsize(1060, 680)
        self.configure(fg_color=BG)
        if os.path.exists(ICON_PATH):
            try:
                self.iconbitmap(ICON_PATH)
            except tk.TclError:
                pass

        self.q = queue.Queue()
        self.engine = None
        self.scanning = False
        self.t0 = 0.0
        self.rows = []                   # (host, port, service, status)
        self.scan_meta = None            # (target text, ports tuple, started)
        self.last_scan = None            # for CSV export
        self.previous = {}               # (target, ports) -> set of (host, port)
        self.filter = "All"
        self.row_n = 0
        self.risk_open = 0
        self.hosts_open = set()
        self.page = None
        self.listen_rows = []
        self.listen_loaded = self.rules_loaded = self.history_loaded = False
        self.history, self.hist_by_base = [], {}
        self.admin = is_admin()
        self.motion = animations_enabled()
        self.local_ip = get_private_ip()
        self.pulse_on = False
        self.tile_counts = {}
        self.theme = self.load_ui_settings().get("theme", "dark")
        if self.theme not in THEMES:
            self.theme = "dark"
        apply_palette(self.theme)
        ctk.set_appearance_mode(self.theme)

        self.setup_fonts()
        self.build_ui("Scan")

        self.bind("<Return>", self.on_enter)
        self.bind("<Escape>", lambda _e: self.stop_scan())
        self.bind("<Control-e>", lambda _e: self.export_csv())
        self.bind("<F5>", lambda _e: self.refresh_current())
        self.bind("<Control-t>", lambda _e: self.toggle_theme())
        for i, (name, _) in enumerate(PAGES, 1):
            self.bind(f"<Control-Key-{i}>", lambda _e, n=name: self.show_page(n))

        self.protocol("WM_DELETE_WINDOW", self.on_close)
        self.poll()
        self.auto_tick()

    # -------------------------------------------------------------- theme ---
    @staticmethod
    def load_ui_settings():
        try:
            with open(UI_SETTINGS_PATH, encoding="utf-8") as f:
                data = json.load(f)
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def save_ui_settings(self):
        data = self.load_ui_settings()
        data["theme"] = self.theme
        try:
            with open(UI_SETTINGS_PATH, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
        except OSError:
            pass

    def toggle_theme(self):
        if self.scanning:
            self.status_label.configure(text="Switch the theme after the scan finishes.",
                                        text_color=FILTER_C)
            return
        st = dict(ip=self.ip_entry.get(), threads=self.threads_entry.get(),
                  timeout=self.timeout_entry.get(), profile=self.profile.get(),
                  custom=self.custom_entry.get(), interval=self.interval_entry.get(),
                  other=self.other_var.get(), auto=self.auto_var.get(),
                  exposed=self.exposed_var.get(), fw_port=self.block_entry.get(),
                  fw_log=self.fw_out.get("1.0", "end-1c"), page=self.page,
                  state=self.state_label.cget("text"), status=self.status_label.cget("text"),
                  progress=self.progress.get(), hist_sel=self.hist_tree.selection())
        self.theme = "light" if self.theme == "dark" else "dark"
        self.save_ui_settings()
        # CTk re-focuses the previously focused widget after recolouring the title bar;
        # park focus on the window so it never points at a widget we are about to destroy.
        self.focus_set()
        self.update_idletasks()
        apply_palette(self.theme)
        ctk.set_appearance_mode(self.theme)
        for w in self.winfo_children():
            w.destroy()
        self.build_ui(st["page"])

        for e, key in ((self.ip_entry, "ip"), (self.threads_entry, "threads"),
                       (self.timeout_entry, "timeout"), (self.interval_entry, "interval")):
            e.delete(0, "end")
            e.insert(0, st[key])
        self.profile.set(st["profile"])
        self.on_mode(st["profile"], focus=False)
        if st["profile"] == "Custom":
            self.custom_entry.delete(0, "end")
            self.custom_entry.insert(0, st["custom"])
        self.other_var.set(st["other"])
        self.auto_var.set(st["auto"])
        self.exposed_var.set(st["exposed"])
        if st["fw_port"]:
            self.block_entry.insert(0, st["fw_port"])
            self.update_fw_summary()
        self.fw_out.configure(state="normal")
        self.fw_out.delete("1.0", "end")
        self.fw_out.insert("end", st["fw_log"] + "\n")
        self.fw_out.configure(state="disabled")
        self.update_cmd()
        self.render_rows()
        self.set_tiles(self.tile_counts)
        self.progress.set(st["progress"])
        state_color = {"COMPLETE": OPEN_C, "STOPPED": FILTER_C, "LOADED": ACCENT}.get(st["state"], MUTED)
        self.set_state(st["state"], state_color, st["status"], SOFT)
        if self.listen_loaded:
            self.refresh_listening()
        if self.rules_loaded:
            self.refresh_rules()
        if self.history_loaded:
            self.render_history()
            keep = [b for b in st["hist_sel"] if self.hist_tree.exists(b)]
            if keep:
                self.hist_tree.selection_set(keep)
        self.focus_set()

    def build_ui(self, page):
        self.configure(fg_color=BG)
        self.setup_tree_style()
        self.build_header()
        self.build_statusbar()
        body = ctk.CTkFrame(self, fg_color=BG, corner_radius=0)
        body.pack(fill="both", expand=True)
        self.build_sidebar(body)
        self.content = ctk.CTkFrame(body, fg_color=BG, corner_radius=0)
        self.content.pack(side="left", fill="both", expand=True)
        self.pages = {n: ctk.CTkFrame(self.content, fg_color=BG, corner_radius=0) for n, _ in PAGES}
        self.build_scan_page(self.pages["Scan"])
        self.build_listening_page(self.pages["Listening"])
        self.build_firewall_page(self.pages["Firewall"])
        self.build_history_page(self.pages["History"])
        self.update_cmd()
        self.show_page(page)

    # ------------------------------------------------------------ styling ---
    def setup_fonts(self):
        have = set(tkfont.families(self))
        pick = lambda *names: next((n for n in names if n in have), names[-1])
        self.fam_ui = pick("Inter", "Segoe UI Variable Text", "Segoe UI")
        self.fam_head = pick("Space Grotesk", "Segoe UI Variable Display", "Segoe UI")
        self.fam_mono = pick("JetBrains Mono", "Cascadia Mono", "Consolas")
        F = lambda fam, size, w="normal": ctk.CTkFont(family=fam, size=size, weight=w)
        self.f_ui, self.f_ui_b = F(self.fam_ui, 15), F(self.fam_ui, 15, "bold")
        self.f_small, self.f_label = F(self.fam_ui, 14), F(self.fam_ui, 12, "bold")
        self.f_h1, self.f_h2 = F(self.fam_head, 28, "bold"), F(self.fam_head, 17, "bold")
        self.f_stat, self.f_logo = F(self.fam_head, 28, "bold"), F(self.fam_head, 19, "bold")
        self.f_icon = F("Segoe UI Symbol", 17)
        self.f_mono, self.f_mono_s = F(self.fam_mono, 15), F(self.fam_mono, 14)
        self.f_mono_b, self.f_mono_l = F(self.fam_mono, 15, "bold"), F(self.fam_mono, 19, "bold")

    def setup_tree_style(self):
        st = ttk.Style(self)
        st.theme_use("clam")
        st.configure("T.Treeview", background=PANEL, fieldbackground=PANEL, foreground=FG,
                     rowheight=38, borderwidth=0, font=(self.fam_mono, -15))
        st.configure("T.Treeview.Heading", background=PANEL_HEAD, foreground=MUTED,
                     relief="flat", borderwidth=0, font=(self.fam_ui, -12, "bold"),
                     padding=(10, 10))
        st.map("T.Treeview", background=[("selected", ROW_SEL)],
               foreground=[("selected", FG)])
        st.map("T.Treeview.Heading", background=[("active", PANEL_HEAD)],
               foreground=[("active", FG)])
        st.layout("T.Treeview", [("Treeview.treearea", {"sticky": "nswe"})])

    # ------------------------------------------------------------ widgets ---
    def card(self, parent, **kw):
        return ctk.CTkFrame(parent, fg_color=PANEL, corner_radius=12, border_width=1,
                            border_color=BORDER, **kw)

    # colour defaults are None and resolved at call time, so they follow the active theme
    def text(self, parent, text, color=None, font=None, **kw):
        return ctk.CTkLabel(parent, text=text, text_color=color or MUTED,
                            font=font or self.f_ui, **kw)

    def caps(self, parent, text, color=None):
        return self.text(parent, text, color or MUTED, self.f_label, anchor="w")

    def entry(self, parent, width, text="", placeholder=""):
        e = ctk.CTkEntry(parent, width=width, height=40, corner_radius=8, fg_color=INPUT,
                         border_width=1, border_color=BORDER, text_color=FG,
                         placeholder_text=placeholder, placeholder_text_color=DIM,
                         font=self.f_mono)
        if text:
            e.insert(0, text)
        e._invalid = False
        e.bind("<FocusIn>", lambda _e: self.set_border(e, True), add="+")
        e.bind("<FocusOut>", lambda _e: self.set_border(e, False), add="+")
        return e

    def set_border(self, w, focused=False):
        w.configure(border_color=RISK_C if w._invalid else ACCENT if focused else BORDER)

    def button(self, parent, text, command, kind="ghost", width=110, height=40):
        style = {
            "primary": dict(fg_color=ACCENT, hover_color=ACCENT_HOV, text_color=ON_ACCENT,
                            text_color_disabled=PRIMARY_DIS, border_width=0),
            "danger": dict(fg_color=DANGER, hover_color=DANGER_HOV, text_color=ON_DANGER,
                           border_width=0),
            "outline": dict(fg_color="transparent", hover_color=DANGER_GHOST,
                            text_color=RISK_C, border_width=1, border_color=DANGER),
            "ghost": dict(fg_color=SURFACE, hover_color=GHOST_HOV, text_color=SOFT,
                          border_width=1, border_color=BORDER_HI),
        }[kind]
        return ctk.CTkButton(parent, text=text, command=command, width=width, height=height,
                             corner_radius=10, font=self.f_ui_b, **style)

    def segmented(self, parent, values, command, width):
        return ctk.CTkSegmentedButton(
            parent, values=values, command=command, width=width, height=36,
            corner_radius=8, fg_color=INPUT, selected_color=SEG_SEL,
            selected_hover_color=SEG_SEL_HOV, unselected_color=INPUT,
            unselected_hover_color=HOVER, text_color=FG, font=self.f_ui_b)

    def chip(self, parent, key, value, color=None):
        c = ctk.CTkFrame(parent, fg_color=CHIP, corner_radius=8, border_width=1,
                         border_color=BORDER)
        self.text(c, key, MUTED, self.f_label).pack(side="left", padx=(10, 6), pady=5)
        v = self.text(c, value, color or FG, self.f_mono_s)
        v.pack(side="left", padx=(0, 10), pady=5)
        return c, v

    def page_header(self, page, title, subtitle):
        row = ctk.CTkFrame(page, fg_color="transparent")
        row.pack(fill="x", pady=(0, 16))
        left = ctk.CTkFrame(row, fg_color="transparent")
        left.pack(side="left")
        self.text(left, title, FG, self.f_h1, anchor="w").pack(anchor="w")
        self.text(left, subtitle, MUTED, self.f_ui, anchor="w").pack(anchor="w")
        right = ctk.CTkFrame(row, fg_color="transparent")
        right.pack(side="right", anchor="s")
        return right

    def stat_tiles(self, parent, specs):
        """specs: [(key, label, color)] -> {key: number label}."""
        row = ctk.CTkFrame(parent, fg_color="transparent")
        row.pack(fill="x", pady=(0, 14))
        out = {}
        for i, (key, label, color) in enumerate(specs):
            row.grid_columnconfigure(i, weight=1, uniform="tiles")
            t = self.card(row)
            t.grid(row=0, column=i, sticky="ew", padx=(0 if i == 0 else 6, 0 if i == len(specs) - 1 else 6))
            top = ctk.CTkFrame(t, fg_color="transparent")
            top.pack(fill="x", padx=16, pady=(12, 0))
            dot = tk.Canvas(top, width=8, height=8, bg=PANEL, highlightthickness=0)
            dot.create_oval(0, 0, 8, 8, fill=color, outline="")
            dot.pack(side="left", padx=(0, 8))
            self.caps(top, label).pack(side="left")
            num = self.text(t, "0", color, self.f_stat, anchor="w")
            num.pack(fill="x", padx=16, pady=(0, 10))
            out[key] = num
        return out

    def table_card(self, parent, title, columns, empty_text, selectmode="browse"):
        """Card with a toolbar row and a striped Treeview. Returns (card, toolbar, tree)."""
        card = self.card(parent)
        bar = ctk.CTkFrame(card, fg_color="transparent")
        bar.pack(fill="x", padx=16, pady=(12, 10))
        self.text(bar, title, FG, self.f_h2).pack(side="left")
        body = ctk.CTkFrame(card, fg_color=PANEL, corner_radius=0)
        body.pack(fill="both", expand=True, padx=1, pady=(0, 10))
        tree = ttk.Treeview(body, columns=[c for c, _ in columns], show="headings",
                            style="T.Treeview", selectmode=selectmode)
        for name, width in columns:
            tree.heading(name, text=name, anchor="w")
            tree.column(name, width=width, minwidth=60, anchor="w")
        tree.tag_configure("alt", background=ROW_ALT)
        tree.tag_configure("hover", background=HOVER)
        sb = ctk.CTkScrollbar(body, command=tree.yview, fg_color=PANEL,
                              button_color=BORDER_HI, button_hover_color=MUTED)
        tree.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y", padx=(0, 4))
        tree.pack(side="left", fill="both", expand=True)
        tree._empty = self.text(body, empty_text, MUTED, self.f_ui, fg_color=PANEL)
        tree._hover = None
        tree.bind("<Motion>", lambda e: self.tree_hover(tree, tree.identify_row(e.y)))
        tree.bind("<Leave>", lambda _e: self.tree_hover(tree, ""))
        self.sync_empty(tree)
        return card, bar, tree

    def tree_hover(self, tree, iid):
        if iid == tree._hover:
            return
        old = tree._hover
        if old and tree.exists(old):
            tags = [t for t in tree.item(old, "tags") if t != "hover"]
            if old in getattr(tree, "_alt", set()):
                tags.append("alt")
            tree.item(old, tags=tags)
        tree._hover = iid or None
        if iid:
            tags = list(tree.item(iid, "tags"))
            if "alt" in tags:
                tree._alt = getattr(tree, "_alt", set()) | {iid}
                tags.remove("alt")
            tree.item(iid, tags=tags + ["hover"])

    def tree_insert(self, tree, values, tags, index, iid=None):
        tags = list(tags) + (["alt"] if index % 2 else [])
        tree.insert("", "end", iid=iid, values=values, tags=tags)

    def tree_clear(self, tree):
        tree.delete(*tree.get_children())
        tree._hover, tree._alt = None, set()
        self.sync_empty(tree)

    def sync_empty(self, tree):
        if tree.get_children():
            tree._empty.place_forget()
        else:
            tree._empty.place(relx=0.5, rely=0.55, anchor="center")
            tree._empty.lift()

    # ------------------------------------------------------------ chrome ---
    def build_header(self):
        head = tk.Frame(self, bg=SURFACE, height=56)
        head.pack(fill="x")
        head.pack_propagate(False)
        tk.Frame(self, bg=BORDER, height=1).pack(fill="x")
        logo = ctk.CTkLabel(head, text="⛨", width=34, height=34, corner_radius=9,
                            fg_color=NAV_SEL, text_color=ACCENT, font=self.f_icon)
        logo.pack(side="left", padx=(20, 12))
        self.text(head, "PortSkanner", FG, self.f_logo).pack(side="left")
        ver = ctk.CTkLabel(head, text=f"v{VERSION}", text_color=ACCENT_TEXT, font=self.f_mono_s,
                           fg_color=NAV_SEL, corner_radius=6, height=22, width=46)
        ver.pack(side="left", padx=10)
        light = self.theme == "light"
        self.theme_btn = self.button(head, "☾  Dark" if light else "☀  Light",
                                     self.toggle_theme, width=104, height=36)
        self.theme_btn.pack(side="right", padx=(10, 20))
        c, _ = self.chip(head, "LOCAL IP", self.local_ip)
        c.pack(side="right")

    def build_statusbar(self):
        bar = tk.Frame(self, bg=SURFACE, height=34)
        bar.pack(side="bottom", fill="x")
        bar.pack_propagate(False)
        tk.Frame(self, bg=BORDER, height=1).pack(side="bottom", fill="x")
        self.dot = tk.Canvas(bar, width=8, height=8, bg=SURFACE, highlightthickness=0)
        self.dot_id = self.dot.create_oval(0, 0, 8, 8, fill=MUTED, outline="")
        self.dot.pack(side="left", padx=(20, 8))
        self.state_label = self.text(bar, "IDLE", MUTED, self.f_label, fg_color=SURFACE)
        self.state_label.pack(side="left", padx=(0, 14))
        self.status_label = self.text(bar, "Ready.", MUTED, self.f_small, fg_color=SURFACE)
        self.status_label.pack(side="left")
        self.elapsed_label = self.text(bar, "Elapsed 0.0s", MUTED, self.f_mono_s, fg_color=SURFACE)
        self.elapsed_label.pack(side="right", padx=(14, 20))
        self.threads_label = self.text(bar, "Threads 0 active", MUTED, self.f_mono_s,
                                       fg_color=SURFACE)
        self.threads_label.pack(side="right")

    def set_state(self, state, color, status=None, status_color=None):
        self.state_label.configure(text=state, text_color=color)
        self.dot.itemconfigure(self.dot_id, fill=color)
        if status is not None:
            self.status_label.configure(text=status, text_color=status_color or MUTED)

    def build_sidebar(self, parent):
        side = ctk.CTkFrame(parent, fg_color=SURFACE, corner_radius=0, width=244)
        side.pack(side="left", fill="y")
        side.pack_propagate(False)
        tk.Frame(parent, bg=BORDER, width=1).pack(side="left", fill="y")
        self.caps(side, "WORKSPACE").pack(fill="x", padx=24, pady=(20, 8))
        self.nav = {}
        for name, glyph in PAGES:
            b = ctk.CTkButton(side, text=f"{glyph}    {name}", anchor="w", height=44,
                              corner_radius=8, fg_color="transparent", hover_color=HOVER,
                              text_color=MUTED, font=self.f_ui_b,
                              command=lambda n=name: self.show_page(n))
            b.pack(fill="x", padx=12, pady=2)
            self.nav[name] = b
        ctk.CTkFrame(side, fg_color="transparent").pack(fill="both", expand=True)

        warn = ctk.CTkFrame(side, fg_color=CHIP, corner_radius=10, border_width=1,
                            border_color=BORDER)
        warn.pack(fill="x", padx=12, pady=(0, 14))
        top = ctk.CTkFrame(warn, fg_color="transparent")
        top.pack(fill="x", padx=14, pady=(12, 4))
        self.text(top, "▲", FILTER_C, self.f_small).pack(side="left", padx=(0, 8))
        self.text(top, "Authorized use only", FG, self.f_ui_b).pack(side="left")
        self.text(warn, "Scan networks you own or are permitted to test.", MUTED, self.f_small,
                  wraplength=180, justify="left", anchor="w").pack(fill="x", padx=14, pady=(0, 12))

        keys = ctk.CTkFrame(side, fg_color="transparent")
        keys.pack(fill="x", padx=24, pady=(0, 20))
        for r, (k, what) in enumerate((("Enter", "Start scan"), ("Esc", "Stop"),
                                       ("Ctrl E", "Export CSV"), ("F5", "Refresh"),
                                       ("Ctrl T", "Light / dark"))):
            ctk.CTkLabel(keys, text=k, font=self.f_mono_s, text_color=FG, fg_color=KBD,
                         corner_radius=4, height=24, width=62).grid(row=r, column=0, sticky="w", pady=2)
            self.text(keys, what, MUTED, self.f_small).grid(row=r, column=1, sticky="w", padx=10)

    def show_page(self, name):
        for p in self.pages.values():
            p.pack_forget()
        self.pages[name].pack(fill="both", expand=True, padx=28, pady=(22, 18))
        self.page = name
        for n, b in self.nav.items():
            on = n == name
            b.configure(fg_color=NAV_SEL if on else "transparent",
                        hover_color=NAV_SEL if on else HOVER,
                        text_color=ACCENT_TEXT if on else MUTED)
        if name == "Listening" and not self.listen_loaded:
            self.refresh_listening()
        elif name == "Firewall" and not self.rules_loaded:
            self.refresh_rules()
        elif name == "History" and not self.history_loaded:
            self.load_history()

    def on_enter(self, _e=None):
        if self.page == "Scan":
            self.start_scan()
        elif self.page == "Firewall":
            self.block_port()
        elif self.page == "Listening":
            self.refresh_listening()
        elif self.page == "History":
            self.load_selected()

    def refresh_current(self):
        if self.page == "Listening":
            self.refresh_listening()
        elif self.page == "Firewall":
            self.refresh_rules()
        elif self.page == "History":
            self.load_history()

    # ---------------------------------------------------------- scan page ---
    def build_scan_page(self, page):
        actions = self.page_header(page, "Scan", "Probe a host or a whole range for open TCP ports.")
        self.button(actions, "Clear", self.clear_table, width=90).pack(side="right")
        self.button(actions, "Export CSV", self.export_csv, width=120).pack(side="right", padx=(0, 10))

        # ---- configuration card ----------------------------------------------
        form = self.card(page)
        form.pack(fill="x", pady=(0, 14))
        grid = ctk.CTkFrame(form, fg_color="transparent")
        grid.pack(fill="x", padx=18, pady=(16, 0))
        grid.grid_columnconfigure(4, weight=1)

        def field(col, label, widget_factory, padx=(0, 14), sticky="w"):
            self.caps(grid, label).grid(row=0, column=col, sticky="w", padx=padx, pady=(0, 6))
            w = widget_factory()
            w.grid(row=1, column=col, sticky=sticky, padx=padx)
            return w

        self.ip_entry = field(0, "TARGET", lambda: self.entry(grid, 230, self.local_ip,
                                                              "192.168.1.0/24"))
        self.threads_entry = field(1, "THREADS", lambda: self.entry(grid, 90, "200"))
        self.timeout_entry = field(2, "TIMEOUT (S)", lambda: self.entry(grid, 90, "0.5"))
        self.profile = field(3, "PORT PROFILE", lambda: ctk.CTkOptionMenu(
            grid, values=list(PORT_PROFILES), command=self.on_mode, width=210, height=40,
            corner_radius=8, fg_color=MENU, button_color=MENU_BTN, button_hover_color=BORDER_HI,
            text_color=FG, dropdown_fg_color=PANEL, dropdown_hover_color=HOVER,
            dropdown_text_color=FG, font=self.f_ui_b, dropdown_font=self.f_ui,
            dynamic_resizing=False))
        self.profile.set("Common")
        self.custom_entry = field(4, "PORTS", lambda: self.entry(
            grid, 160, placeholder="80, 443, 8000-8100"), padx=0, sticky="ew")
        self.on_mode("Common", focus=False)
        for e in (self.ip_entry, self.threads_entry, self.timeout_entry, self.custom_entry):
            e.bind("<KeyRelease>", self.update_cmd, add="+")

        row = ctk.CTkFrame(form, fg_color="transparent")
        row.pack(fill="x", padx=18, pady=(14, 0))
        self.other_var = tk.BooleanVar(value=False)
        self.auto_var = tk.BooleanVar(value=False)
        cb = dict(fg_color=ACCENT, hover_color=ACCENT_HOV, border_color=BORDER_HI,
                  border_width=2, corner_radius=5, checkbox_width=20, checkbox_height=20,
                  text_color=SOFT, checkmark_color=ON_ACCENT, font=self.f_ui)
        ctk.CTkCheckBox(row, text="Show filtered / closed", variable=self.other_var, **cb
                        ).pack(side="left", padx=(0, 24))
        ctk.CTkCheckBox(row, text="Auto-scan every", variable=self.auto_var, **cb
                        ).pack(side="left", padx=(0, 8))
        self.interval_entry = self.entry(row, 56, "5")
        self.interval_entry.configure(height=34)
        self.interval_entry.pack(side="left")
        self.text(row, "min", MUTED, self.f_ui).pack(side="left", padx=8)
        self.scan_btn = self.button(row, "▶  Start scan", self.start_scan, "primary", 150)
        self.scan_btn.pack(side="right")
        self.button(row, "■  Stop", self.stop_scan, "outline", 100).pack(side="right", padx=(0, 10))

        self.form_error = self.text(form, "", RISK_C, self.f_small, anchor="w")
        self.form_error.pack(fill="x", padx=18, pady=(6, 0))

        term = ctk.CTkFrame(form, fg_color=INPUT, corner_radius=8, border_width=1,
                            border_color=BORDER)
        term.pack(fill="x", padx=18, pady=(4, 16))
        self.cmd_label = self.text(term, "", ACCENT_TEXT, self.f_mono, anchor="w")
        self.cmd_label.pack(fill="x", padx=12, pady=7)

        # ---- live stats --------------------------------------------------------
        self.tiles = self.stat_tiles(page, [
            ("OPEN", "OPEN", OPEN_C), ("FILTERED", "FILTERED", FILTER_C),
            ("CLOSED", "CLOSED", MUTED), ("RISK", "HIGH RISK", RISK_C),
            ("HOSTS", "HOSTS EXPOSED", ACCENT)])
        self.progress = ctk.CTkProgressBar(page, progress_color=ACCENT, fg_color=PANEL_HEAD,
                                           height=6, corner_radius=3)
        self.progress.set(0)
        self.progress.pack(fill="x", pady=(0, 14))

        self.alert = ctk.CTkFrame(page, fg_color=RISK_BG, corner_radius=10, border_width=1,
                                  border_color=RISK_BORDER)
        self.alert_label = self.text(self.alert, "", RISK_C, self.f_mono_s, anchor="w",
                                     justify="left", wraplength=900)
        self.alert_label.pack(fill="x", padx=14, pady=10)

        # ---- results + details ---------------------------------------------------
        self.results = ctk.CTkFrame(page, fg_color="transparent")
        self.results.pack(fill="both", expand=True)
        card, bar, self.tree = self.table_card(
            self.results, "Results",
            [("HOST", 170), ("PORT", 80), ("SERVICE", 140), ("STATUS", 130), ("RISK", 100)],
            "No results yet. Set a target and press Start scan (Enter).")
        card.pack(side="left", fill="both", expand=True)
        self.tree.tag_configure("OPEN", foreground=OPEN_C)
        self.tree.tag_configure("FILTERED", foreground=FILTER_C)
        self.tree.tag_configure("CLOSED", foreground=MUTED)
        self.filter_seg = self.segmented(bar, ["All", "Open", "Filtered", "Closed"],
                                         self.on_filter, 300)
        self.filter_seg.set("All")
        self.filter_seg.pack(side="right")
        self.count_label = self.text(bar, "0 rows", MUTED, self.f_mono_s)
        self.count_label.pack(side="left", padx=10)
        self.tree.bind("<<TreeviewSelect>>", self.on_select)
        self.build_details(self.results)

    def build_details(self, parent):
        d = self.card(parent, width=290)
        d.pack(side="right", fill="y", padx=(14, 0))
        d.pack_propagate(False)
        self.text(d, "Details", FG, self.f_h2, anchor="w").pack(fill="x", padx=18, pady=(14, 8))
        self.det_empty = self.text(d, "Select a row to see the service, status and risk notes.",
                                   MUTED, self.f_ui, wraplength=240, justify="left", anchor="w")
        self.det_empty.pack(fill="x", padx=18)
        self.det = ctk.CTkFrame(d, fg_color="transparent")
        self.det_addr = self.text(self.det, "", FG, self.f_mono_l, anchor="w")
        self.det_addr.pack(fill="x", pady=(0, 6))
        grid = ctk.CTkFrame(self.det, fg_color="transparent")
        grid.pack(fill="x")
        self.det_vals = {}
        for r, key in enumerate(("SERVICE", "STATUS", "RISK")):
            self.caps(grid, key).grid(row=r, column=0, sticky="w", pady=4)
            v = self.text(grid, "", FG, self.f_mono_s, anchor="w")
            v.grid(row=r, column=1, sticky="w", padx=14, pady=4)
            self.det_vals[key] = v
        self.det_note = ctk.CTkLabel(self.det, text="", text_color=SOFT, font=self.f_small,
                                     wraplength=226, justify="left", anchor="w", padx=10, pady=8,
                                     fg_color=CHIP, corner_radius=8)
        self.det_note.pack(fill="x", pady=(10, 10))
        self.det_block = self.button(self.det, "Block port in firewall", self.block_selected,
                                     "outline", 250)
        self.det_block.pack(fill="x")
        self.text(self.det, "Rated from a built-in list of risky services - not a live test.",
                  MUTED, self.f_label, wraplength=240, justify="left", anchor="w"
                  ).pack(fill="x", pady=(8, 0))
        self.selected_port = None

    def on_select(self, _e=None):
        sel = self.tree.selection()
        if not sel:
            self.det.pack_forget()
            self.det_empty.pack(fill="x", padx=18)
            return
        host, port, svc, status_txt, _risk = self.tree.item(sel[0], "values")
        port, status = int(port), status_txt.split()[-1]
        self.selected_port = port
        self.det_empty.pack_forget()
        self.det.pack(fill="x", padx=18)
        self.det_addr.configure(text=f"{host}:{port}")
        self.det_vals["SERVICE"].configure(text=svc)
        self.det_vals["STATUS"].configure(
            text=STATUS_MARK[status],
            text_color={"OPEN": OPEN_C, "FILTERED": FILTER_C}.get(status, MUTED))
        risky = port in HIGH_RISK
        self.det_vals["RISK"].configure(
            text=("▲  High" if status == "OPEN" else "△  High if opened") if risky else "—  Low",
            text_color=(RISK_C if status == "OPEN" else FILTER_C) if risky else MUTED)
        note = RISK_NOTES.get(port)
        if not note:
            note = ("Nothing specific on record for this port. Close it if you don't need it."
                    if status == "OPEN" else
                    "Not reachable right now." if status == "CLOSED" else
                    "No answer - a firewall is probably dropping the traffic.")
        self.det_note.configure(text=note)

    def block_selected(self):
        if self.selected_port is None:
            return
        self.block_entry.delete(0, "end")
        self.block_entry.insert(0, str(self.selected_port))
        self.show_page("Firewall")
        self.update_fw_summary()
        self.block_entry.focus_set()

    def on_mode(self, value, focus=True):
        """Profile picked: show its ports read-only, or unlock the box for Custom."""
        custom = value == "Custom"
        self.custom_entry.configure(state="normal")
        if not custom:
            ports = PORT_PROFILES.get(value)
            self.custom_entry.delete(0, "end")
            self.custom_entry.insert(0, compress_ports(ports) if ports else "1-65535")
        self.custom_entry.configure(state="normal" if custom else "disabled",
                                    fg_color=INPUT if custom else SURFACE,
                                    text_color=FG if custom else MUTED)
        if custom and focus:
            self.custom_entry.focus_set()
            self.custom_entry.select_range(0, "end")
        label = getattr(self, "cmd_label", None)
        if label is not None and label.winfo_exists():
            self.update_cmd()

    def update_cmd(self, *_):
        self.clear_field_errors()
        prof = self.profile.get()
        ports = ("1-65535" if prof.startswith("All") else
                 self.custom_entry.get().strip().replace(" ", "") or "?" if prof == "Custom"
                 else prof.lower().replace(" / ", "-").replace(" ", "-"))
        self.cmd_label.configure(
            text=f"$ portskanner --target {self.ip_entry.get().strip() or '?'} "
                 f"--ports {ports} --threads {self.threads_entry.get().strip() or '?'} "
                 f"--timeout {self.timeout_entry.get().strip() or '?'}")

    def field_error(self, widget, msg):
        widget._invalid = True
        self.set_border(widget, True)
        self.form_error.configure(text=f"▲  {msg}")
        widget.focus_set()

    def clear_field_errors(self):
        if not self.form_error.cget("text"):
            return
        self.form_error.configure(text="")
        for e in (self.ip_entry, self.threads_entry, self.timeout_entry, self.custom_entry):
            if e._invalid:
                e._invalid = False
                self.set_border(e, self.focus_get() is e._entry)

    def on_filter(self, value):
        self.filter = value
        self.render_rows()

    def row_values(self, r):
        host, port, svc, status = r
        risk = "▲  High" if status == "OPEN" and port in HIGH_RISK else "—"
        return host, port, svc, STATUS_MARK[status], risk

    def insert_row(self, r):
        if self.filter != "All" and r[3] != self.filter.upper():
            return
        self.tree_insert(self.tree, self.row_values(r), (r[3],), self.row_n)
        self.row_n += 1
        if self.row_n == 1:
            self.sync_empty(self.tree)

    def render_rows(self):
        self.tree_clear(self.tree)
        self.row_n = 0
        for r in self.rows:
            self.insert_row(r)
        self.sync_empty(self.tree)
        self.update_count()
        self.on_select()

    def update_count(self):
        shown = self.row_n
        total = len(self.rows)
        self.count_label.configure(
            text=f"{shown} row{'s' * (shown != 1)}" if shown == total else f"{shown} of {total} rows")

    def set_tiles(self, counts):
        self.tile_counts = dict(counts)
        for k in ("OPEN", "FILTERED", "CLOSED"):
            self.tiles[k].configure(text=f"{counts.get(k, 0):,}")
        self.tiles["RISK"].configure(text=str(self.risk_open))
        self.tiles["HOSTS"].configure(text=str(len(self.hosts_open)))

    def show_alert(self, text, danger=True):
        if not text:
            self.alert.pack_forget()
            return
        self.alert.configure(fg_color=RISK_BG if danger else CHIP,
                             border_color=RISK_BORDER if danger else BORDER)
        self.alert_label.configure(text=text, text_color=RISK_C if danger else SOFT)
        self.alert.pack(fill="x", pady=(0, 14), before=self.results)

    # ---------------------------------------------------------- scanning ---
    def start_scan(self, auto=False):
        if self.scanning:
            return
        self.clear_field_errors()

        def num(widget, cast, lo, hi, what):
            try:
                v = cast(widget.get().strip())
            except ValueError:
                raise FieldError(widget, f"{what} must be a number.") from None
            if not lo <= v <= hi:
                raise FieldError(widget, f"{what} must be between {lo} and {hi}.")
            return v

        try:
            try:
                targets = parse_targets(self.ip_entry.get())
            except ValueError as e:
                raise FieldError(self.ip_entry, str(e).replace("\n", " ")) from None
            nthreads = num(self.threads_entry, int, 1, 1000, "Threads")
            timeout = num(self.timeout_entry, float, 0.05, 10, "Timeout")
            prof = self.profile.get()
            if prof == "Custom":
                try:
                    ports = parse_ports(self.custom_entry.get())
                except ValueError as e:
                    raise FieldError(self.custom_entry, str(e)) from None
            elif prof.startswith("All"):
                ports = list(range(1, 65536))
            else:
                ports = sorted(PORT_PROFILES[prof])
        except FieldError as e:
            if auto:
                self.set_state("IDLE", MUTED, f"Auto-scan skipped: {e}", FILTER_C)
            else:
                self.field_error(e.widget, str(e))
            return

        if not auto:
            public = any(not (ipaddress.ip_address(h).is_private or
                              ipaddress.ip_address(h).is_loopback) for h in targets)
            if public and not messagebox.askyesno(
                    "Public address",
                    "This includes a public (non-private) address.\n"
                    "Only scan systems you own or are authorised to test.\n\nContinue?"):
                return
            total = len(targets) * len(ports)
            worst = total * timeout / min(nthreads, total)
            if worst > 300 and not messagebox.askyesno(
                    "Long scan",
                    f"{total:,} checks. Worst case about {worst / 60:.0f} minutes if many "
                    "ports are filtered.\n\nContinue?"):
                return

        self.clear_table()
        self.engine = ScanEngine(
            targets, ports, timeout, nthreads, self.other_var.get(),
            on_row=lambda h, p, s: self.q.put(("row", h, p, s)))
        self.scan_meta = (self.ip_entry.get().strip(), tuple(ports), datetime.datetime.now())
        self.scanning = True
        self.t0 = time.monotonic()
        self.scan_btn.configure(state="disabled", text="Scanning…")
        self.set_state("SCANNING", ACCENT,
                       f"{'Auto-scan: ' if auto else ''}Scanning {len(targets)} host(s) "
                       f"across {len(ports):,} port(s)…")
        self.show_alert("")
        self.pulse()
        eng = self.engine
        threading.Thread(target=lambda: (eng.run(), self.q.put(("done",))),
                         daemon=True).start()

    def pulse(self):
        if not self.scanning:
            return
        if self.motion:
            self.pulse_on = not self.pulse_on
            self.dot.itemconfigure(self.dot_id, fill=ACCENT if self.pulse_on else PULSE_DIM)
        self.after(500, self.pulse)

    def stop_scan(self):
        if self.engine and self.scanning:
            self.engine.stop.set()
            self.set_state("STOPPING", FILTER_C, "Stopping - waiting for open probes to finish…")

    def poll(self):
        try:
            while True:
                msg = self.q.get_nowait()
                if msg[0] == "row":
                    self.add_row(*msg[1:])
                elif msg[0] == "done":
                    self.finish_scan()
                elif msg[0] == "rules":
                    self.show_rules(msg[1])
        except queue.Empty:
            pass
        if self.scanning and self.engine:
            e = self.engine
            frac = e.done / e.total if e.total else 1
            self.progress.set(frac)
            self.set_tiles(e.counts)
            self.update_count()
            self.threads_label.configure(text=f"Threads {e.active} active  ·  {frac * 100:.0f}%")
            self.elapsed_label.configure(text=f"Elapsed {time.monotonic() - self.t0:.1f}s")
        self.after(100, self.poll)

    def add_row(self, host, port, status):
        svc = service_name(port)
        r = (host, port, svc, status)
        self.rows.append(r)
        if status == "OPEN":
            self.hosts_open.add(host)
            self.risk_open += port in HIGH_RISK
        self.insert_row(r)

    def clear_table(self):
        if self.scanning:
            return
        self.rows = []
        self.risk_open = 0
        self.hosts_open = set()
        self.render_rows()
        self.set_tiles({})
        self.progress.set(0)
        self.show_alert("")

    def finish_scan(self):
        e = self.engine
        elapsed = time.monotonic() - self.t0
        stopped = e.stop.is_set()
        self.scanning = False
        self.scan_btn.configure(state="normal", text="▶  Start scan")
        self.threads_label.configure(text="Threads 0 active")
        self.elapsed_label.configure(text=f"Elapsed {elapsed:.1f}s")
        if not stopped:
            self.progress.set(1)

        self.rows.sort(key=lambda r: (int(ipaddress.ip_address(r[0])), r[1]))
        self.render_rows()
        c = e.counts
        self.set_tiles(c)
        summary = (f"{len(e.targets)} host(s) · {c['OPEN']} open · {c['FILTERED']} filtered · "
                   f"{c['CLOSED']} closed · {elapsed:.1f}s")
        if stopped:
            self.set_state("STOPPED", FILTER_C, "Stopped early - " + summary, FILTER_C)
        else:
            self.set_state("COMPLETE", OPEN_C, "Scan complete - " + summary, SOFT)

        target, ports, started = self.scan_meta
        key = (target, ports)
        found = set(e.open_found)
        prev = self.previous.get(key)
        if prev is None and not stopped:
            prev = self.history_prev(target, compress_ports(ports))
        if prev is not None and not stopped:
            new, gone = found - prev, prev - found
            lines = []
            if new:
                lines.append("▲  NEWLY OPEN since last scan: " +
                             ", ".join(f"{h}:{p}" for h, p in sorted(new)))
            if gone:
                lines.append("▼  Closed since last scan: " +
                             ", ".join(f"{h}:{p}" for h, p in sorted(gone)))
            self.show_alert("\n".join(lines), danger=bool(new))
        if not stopped:
            self.previous[key] = found

        self.last_scan = (target, started, list(self.rows))
        if not stopped:
            self.save_scan(target, started, elapsed, c, found, ports, self.rows)

    def export_csv(self):
        if not self.last_scan:
            self.set_state(self.state_label.cget("text"), self.dot.itemcget(self.dot_id, "fill"),
                           "Nothing to export yet - run a scan first.", FILTER_C)
            return
        target, started, rows = self.last_scan
        safe = re.sub(r"[^0-9A-Za-z.]+", "_", target)
        path = filedialog.asksaveasfilename(
            defaultextension=".csv", filetypes=[("CSV", "*.csv")],
            initialfile=f"scan-{safe}-{started:%Y%m%d_%H%M}.csv")
        if path:
            with open(path, "w", newline="", encoding="utf-8") as f:
                w = csv.writer(f)
                w.writerow(["host", "port", "service", "status", "scanned_at"])
                w.writerows((*r, started.isoformat(timespec="seconds")) for r in rows)
            self.status_label.configure(text=f"Exported {len(rows)} rows to {os.path.basename(path)}",
                                        text_color=OPEN_C)

    def interval_ms(self):
        try:
            return max(1, int(float(self.interval_entry.get()))) * 60_000
        except ValueError:
            return 5 * 60_000

    def auto_tick(self):
        if self.auto_var.get():
            self.start_scan(auto=True)   # skipped if a scan is already running
        self.after(self.interval_ms(), self.auto_tick)

    # ----------------------------------------------------- listening page ---
    def build_listening_page(self, page):
        actions = self.page_header(page, "Listening",
                                   "Programs on this PC that accept TCP connections.")
        self.button(actions, "↻  Refresh", self.refresh_listening, "primary", 120).pack(side="right")
        self.listen_tiles = self.stat_tiles(page, [
            ("ALL", "LISTENING", ACCENT), ("EXPOSED", "EXPOSED TO NETWORK", FILTER_C),
            ("LOCAL", "LOCALHOST ONLY", MUTED), ("PROCS", "PROGRAMS", SOFT)])
        self.listen_hint = self.text(
            page, "▲ All interfaces = reachable from other devices unless the firewall blocks it."
            if psutil else "Tip: python -m pip install psutil  to see the owning program.",
            MUTED, self.f_small, anchor="w")
        self.listen_hint.pack(side="bottom", fill="x", pady=(10, 0))
        card, bar, self.listen_tree = self.table_card(
            page, "Sockets",
            [("PORT", 80), ("SERVICE", 120), ("EXPOSURE", 190), ("ADDRESS", 150),
             ("PROCESS", 220), ("PID", 80)],
            "Press Refresh to list listening ports.")
        card.pack(fill="both", expand=True)
        self.listen_tree.tag_configure("WARN", foreground=FILTER_C)
        self.listen_tree.tag_configure("LOCAL", foreground=MUTED)
        self.listen_tree.tag_configure("IFACE", foreground=FG)
        self.exposed_var = tk.BooleanVar(value=False)
        ctk.CTkSwitch(bar, text="Exposed only", variable=self.exposed_var,
                      command=self.render_listening, progress_color=ACCENT,
                      button_color=FG, button_hover_color=KNOB_HOV, fg_color=BORDER_HI,
                      text_color=SOFT, font=self.f_ui).pack(side="right")
        self.listen_count = self.text(bar, "", MUTED, self.f_mono_s)
        self.listen_count.pack(side="left", padx=10)

    def refresh_listening(self):
        self.listen_loaded = True
        try:
            rows = listening_ports()
        except Exception as e:  # psutil.AccessDenied, netstat failure...
            self.listen_hint.configure(
                text=f"Could not read listening ports: {e}  (try running as administrator)",
                text_color=RISK_C)
            return
        self.listen_rows = sorted(rows, key=lambda r: (r[1] not in ("0.0.0.0", "::"), r[0], r[1]))
        exposed = sum(r[1] in ("0.0.0.0", "::") for r in rows)
        local = sum(r[1].startswith("127.") or r[1] == "::1" for r in rows)
        self.listen_tiles["ALL"].configure(text=str(len(rows)))
        self.listen_tiles["EXPOSED"].configure(text=str(exposed))
        self.listen_tiles["LOCAL"].configure(text=str(local))
        self.listen_tiles["PROCS"].configure(text=str(len({r[3] for r in rows if r[3]})))
        self.render_listening()

    def render_listening(self):
        self.tree_clear(self.listen_tree)
        n = 0
        for port, addr, name, pid in self.listen_rows:
            wide = addr in ("0.0.0.0", "::")
            if self.exposed_var.get() and not wide:
                continue
            local = addr.startswith("127.") or addr == "::1"
            tag, label = (("WARN", "▲  All interfaces") if wide else
                          ("LOCAL", "●  Localhost only") if local else
                          ("IFACE", "◆  One interface"))
            self.tree_insert(self.listen_tree, (port, service_name(port), label, addr, name, pid),
                             (tag,), n)
            n += 1
        self.sync_empty(self.listen_tree)
        self.listen_count.configure(text=f"{n} socket{'s' * (n != 1)}")

    # ------------------------------------------------------- history page ---
    def build_history_page(self, page):
        actions = self.page_header(page, "History",
                                   "Every finished scan is saved. Ctrl-click two scans to compare them.")
        self.button(actions, "↑  Load into Scan", self.load_selected, "primary", 160).pack(side="right")
        self.button(actions, "Delete", self.delete_scans, "outline", 100).pack(side="right", padx=(0, 10))
        self.button(actions, "↻  Refresh", self.load_history, width=110).pack(side="right", padx=(0, 10))

        # comparison sits at the bottom so the table takes the remaining height
        cmp = ctk.CTkFrame(page, fg_color="transparent")
        cmp.pack(side="bottom", fill="x", pady=(14, 0))
        head = ctk.CTkFrame(cmp, fg_color="transparent")
        head.pack(fill="x", pady=(0, 8))
        self.caps(head, "COMPARISON", FG).pack(side="left")
        self.cmp_title = self.text(head, "", MUTED, self.f_mono_s)
        self.cmp_title.pack(side="left", padx=10)
        self.cmp_grid = ctk.CTkFrame(cmp, fg_color="transparent")
        self.cmp_boxes = {}
        for i, (key, label, color) in enumerate((("new", "+  NEWLY OPEN", RISK_C),
                                                 ("gone", "−  CLOSED SINCE", OPEN_C),
                                                 ("same", "=  UNCHANGED OPEN", MUTED))):
            self.cmp_grid.grid_columnconfigure(i, weight=1, uniform="cmp")
            box = self.card(self.cmp_grid, height=150)
            box.grid(row=0, column=i, sticky="nsew", padx=(0 if i == 0 else 6, 0 if i == 2 else 6))
            box.pack_propagate(False)
            title = self.caps(box, label, color)
            title.pack(fill="x", padx=16, pady=(12, 6))
            body = self.text(box, "", SOFT, self.f_mono_s, anchor="nw", justify="left")
            body.pack(fill="both", expand=True, padx=16, pady=(0, 10))
            self.cmp_boxes[key] = (title, label, body)
        self.cmp_empty = ctk.CTkFrame(cmp, fg_color=PANEL, corner_radius=12, border_width=1,
                                      border_color=BORDER_HI, height=150)
        self.cmp_empty.pack_propagate(False)
        self.text(self.cmp_empty, "Select exactly two scans above (Ctrl-click) to see what changed.",
                  MUTED, self.f_ui).pack(expand=True)
        self.cmp_empty.pack(fill="x")

        card, bar, self.hist_tree = self.table_card(
            page, "Saved scans",
            [("#", 60), ("WHEN", 180), ("TARGET", 170), ("PORTS", 200), ("OPEN", 80),
             ("FILTERED", 90), ("CLOSED", 80), ("TIME", 80)],
            "No saved scans yet. Finished scans appear here automatically.", "extended")
        card.pack(fill="both", expand=True)
        self.hist_count = self.text(bar, "", MUTED, self.f_mono_s)
        self.hist_count.pack(side="left", padx=10)
        self.hist_tree.bind("<<TreeviewSelect>>", self.update_compare)
        self.hist_tree.bind("<Double-1>", lambda _e: self.load_selected())

    @staticmethod
    def parse_legacy(path):
        """Older PortSkanner versions saved only a .txt summary with the open ports."""
        try:
            with open(path, encoding="utf-8") as f:
                text = f.read()
        except OSError:
            return None
        meta, opens = {}, []
        for line in text.splitlines():
            parts = line.split("\t")
            if len(parts) >= 2 and parts[1].isdigit():
                opens.append((parts[0], int(parts[1])))
            elif ":" in line:
                k, v = line.split(":", 1)
                meta[k.strip()] = v.strip()
        try:
            started = datetime.datetime.fromisoformat(meta["Started"]).isoformat(timespec="seconds")
            elapsed = float(meta.get("Elapsed", "0").rstrip("s") or 0)
        except (KeyError, ValueError):
            return None
        m = re.search(r"Open:\s*(\d+)\s+Filtered:\s*(\d+)\s+Closed:\s*(\d+)", text)
        counts = (dict(zip(("OPEN", "FILTERED", "CLOSED"), map(int, m.groups()))) if m
                  else {"OPEN": len(opens), "FILTERED": 0, "CLOSED": 0})
        return {"target": meta.get("Target", "?"), "started": started, "elapsed": elapsed,
                "ports": None, "nports": None, "counts": counts, "open": opens,
                "rows": [(h, p, service_name(p), "OPEN") for h, p in opens]}

    def load_history(self):
        self.history_loaded = True
        entries = {}
        try:
            names = sorted(os.listdir(SCAN_DIR))
        except OSError:
            names = []
        for n in names:            # ".json" sorts before ".txt", so JSON wins over legacy
            base, ext = os.path.splitext(os.path.join(SCAN_DIR, n))
            if not n.startswith("scan-") or base in entries:
                continue
            if ext == ".json":
                try:
                    with open(base + ext, encoding="utf-8") as f:
                        e = json.load(f)
                    e["open"] = [tuple(x) for x in e["open"]]
                    e["rows"] = [tuple(r) for r in e["rows"]]
                except (OSError, ValueError, KeyError, TypeError):
                    continue
            elif ext == ".txt":
                e = self.parse_legacy(base + ext)
                if not e:
                    continue
            else:
                continue
            e["base"] = base
            entries[base] = e
        self.history = sorted(entries.values(), key=lambda e: e["started"])
        self.render_history()

    def render_history(self):
        for i, e in enumerate(self.history, 1):
            e["num"] = i
        self.hist_by_base = {e["base"]: e for e in self.history}
        self.tree_clear(self.hist_tree)
        for i, e in enumerate(reversed(self.history)):
            c = e["counts"]
            self.tree_insert(self.hist_tree,
                             (f"#{e['num']}", e["started"].replace("T", "  "), e["target"],
                              ports_label(e.get("ports"), e.get("nports")), c.get("OPEN", 0),
                              c.get("FILTERED", 0), c.get("CLOSED", 0), f"{e['elapsed']:.1f}s"),
                             (), i, iid=e["base"])
        self.sync_empty(self.hist_tree)
        if len(self.history) >= 2:         # preselect the two newest so the diff is visible
            self.hist_tree.selection_set([self.history[-2]["base"], self.history[-1]["base"]])
        self.update_compare()

    def update_compare(self, _e=None):
        sel = self.hist_tree.selection()
        n = len(self.history)
        self.hist_count.configure(text=f"{n} scan{'s' * (n != 1)}  ·  {len(sel)} selected")
        if len(sel) != 2:
            self.cmp_title.configure(text="")
            self.cmp_grid.pack_forget()
            self.cmp_empty.pack(fill="x")
            return
        a, b = sorted((self.hist_by_base[x] for x in sel), key=lambda e: e["started"])
        A, B = set(a["open"]), set(b["open"])
        title = f"#{a['num']} (older)  →  #{b['num']} (newer)"
        if a["target"] != b["target"] or a.get("ports") != b.get("ports"):
            title += "    ▲ different target or port set"
        self.cmp_title.configure(text=title)

        def fmt(items, limit=5):
            items = sorted(items)
            lines = [f"{h}:{p}  {service_name(p)}" for h, p in items[:limit]]
            if len(items) > limit:
                lines.append(f"… and {len(items) - limit} more")
            return "\n".join(lines) or "None"

        for key, items in (("new", B - A), ("gone", A - B), ("same", A & B)):
            title_lbl, label, body = self.cmp_boxes[key]
            title_lbl.configure(text=f"{label}  ·  {len(items)}")
            body.configure(text=fmt(items), text_color=SOFT if items else MUTED)
        self.cmp_empty.pack_forget()
        self.cmp_grid.pack(fill="x")

    def load_selected(self):
        sel = self.hist_tree.selection()
        if len(sel) != 1:
            self.set_state(self.state_label.cget("text"), self.dot.itemcget(self.dot_id, "fill"),
                           "Select one scan to load it into the Scan page.", FILTER_C)
            return
        if self.scanning:
            self.status_label.configure(text="Stop the running scan first.", text_color=FILTER_C)
            return
        e = self.hist_by_base[sel[0]]
        self.rows = list(e["rows"])
        self.hosts_open = {h for h, _ in e["open"]}
        self.risk_open = sum(p in HIGH_RISK for _, p in e["open"])
        self.render_rows()
        self.set_tiles(e["counts"])
        self.progress.set(1)
        self.show_alert("")
        self.ip_entry.delete(0, "end")
        self.ip_entry.insert(0, e["target"])
        spec = e.get("ports")
        mode = profile_for_spec(spec) if spec else "Common"
        self.profile.set(mode)
        self.on_mode(mode, focus=False)
        if mode == "Custom":
            self.custom_entry.delete(0, "end")
            self.custom_entry.insert(0, spec)
        self.update_cmd()
        started = datetime.datetime.fromisoformat(e["started"])
        self.last_scan = (e["target"], started, list(self.rows))
        self.show_page("Scan")
        self.set_state("LOADED", ACCENT, f"Loaded scan #{e['num']} from "
                       f"{e['started'].replace('T', ' ')} - {len(self.rows)} rows", SOFT)

    def delete_scans(self):
        sel = self.hist_tree.selection()
        if not sel:
            self.set_state(self.state_label.cget("text"), self.dot.itemcget(self.dot_id, "fill"),
                           "Select the scans you want to delete first.", FILTER_C)
            return
        if not messagebox.askyesno(
                "Delete scans",
                f"Permanently delete {len(sel)} saved scan(s) from the scans folder?\n"
                "This cannot be undone."):
            return
        for base in sel:
            for ext in (".json", ".txt"):
                try:
                    os.remove(base + ext)
                except OSError:
                    pass
        self.load_history()

    def save_scan(self, target, started, elapsed, counts, found, ports, rows):
        entry = {"target": target, "started": started.isoformat(timespec="seconds"),
                 "elapsed": round(elapsed, 2), "ports": compress_ports(ports),
                 "nports": len(ports), "counts": dict(counts),
                 "open": sorted(found), "rows": list(rows)}
        try:
            os.makedirs(SCAN_DIR, exist_ok=True)
            safe = re.sub(r"[^0-9A-Za-z.]+", "_", target)
            base = os.path.join(SCAN_DIR, f"scan-{started:%Y-%m-%d_%H-%M-%S}-{safe}")
            with open(base + ".txt", "w", encoding="utf-8") as f:
                f.write(f"Target: {target}\nStarted: {started}\nElapsed: {elapsed:.1f}s\n"
                        f"Open: {counts['OPEN']}  Filtered: {counts['FILTERED']}  "
                        f"Closed: {counts['CLOSED']}\n\n")
                f.writelines(f"{h}\t{p}\t{service_name(p)}\n" for h, p in sorted(found))
            with open(base + ".json", "w", encoding="utf-8") as f:
                json.dump(entry, f)
        except OSError:
            return
        if self.history_loaded:
            entry["base"] = base
            self.history = [e for e in self.history if e["base"] != base] + [entry]
            self.render_history()

    def history_prev(self, target, spec):
        """Open ports of the latest saved scan with the same target and port set."""
        if not self.history_loaded:
            self.load_history()
        for e in reversed(self.history):
            if e["target"] == target and e.get("ports") == spec:
                return set(e["open"])
        return None

    # ------------------------------------------------------ firewall page ---
    def build_firewall_page(self, page):
        actions = self.page_header(page, "Firewall",
                                   "Block or unblock inbound TCP ports with Windows Firewall.")
        self.button(actions, "↻  Refresh rules", self.refresh_rules, width=150).pack(side="right")

        if not self.admin:
            ban = ctk.CTkFrame(page, fg_color=AMBER_BG, corner_radius=10, border_width=1,
                               border_color=AMBER_BORDER)
            ban.pack(fill="x", pady=(0, 14))
            self.text(ban, "▲", FILTER_C, self.f_ui_b).pack(side="left", padx=(14, 10), pady=10)
            self.text(ban, "Not running as administrator - block and unblock will fail. "
                           "Restart PortSkanner as administrator to change rules.",
                      FILTER_C, self.f_ui, anchor="w").pack(side="left", pady=10)

        form = self.card(page)
        form.pack(fill="x", pady=(0, 14))
        grid = ctk.CTkFrame(form, fg_color="transparent")
        grid.pack(fill="x", padx=18, pady=(16, 0))
        self.caps(grid, "PORT").grid(row=0, column=0, sticky="w", pady=(0, 6))
        self.block_entry = self.entry(grid, 160, placeholder="1-65535")
        self.block_entry.grid(row=1, column=0, sticky="w")
        self.block_entry.bind("<KeyRelease>", self.update_fw_summary, add="+")
        for col, (key, val) in enumerate((("PROTOCOL", "TCP"), ("DIRECTION", "Inbound")), 1):
            self.caps(grid, key).grid(row=0, column=col, sticky="w", padx=(18, 0), pady=(0, 6))
            ctk.CTkLabel(grid, text=val, font=self.f_mono, text_color=SOFT, fg_color=CHIP,
                         corner_radius=8, height=40, width=100).grid(row=1, column=col,
                                                                    sticky="w", padx=(18, 0))
        btns = ctk.CTkFrame(grid, fg_color="transparent")
        btns.grid(row=1, column=3, sticky="e")
        grid.grid_columnconfigure(3, weight=1)
        self.button(btns, "Unblock", self.unblock_port, width=110).pack(side="right")
        self.button(btns, "Block port", self.block_port, "danger", 130).pack(side="right", padx=(0, 10))
        self.fw_summary = self.text(form, "Enter a port from 1 to 65535.", MUTED, self.f_ui,
                                    anchor="w")
        self.fw_summary.pack(fill="x", padx=18, pady=(10, 0))
        self.fw_warn = self.text(form, "", RISK_C, self.f_small, anchor="w")
        self.fw_warn.pack(fill="x", padx=18, pady=(2, 14))

        log = self.card(page)
        log.pack(side="bottom", fill="x", pady=(14, 0))
        self.caps(log, "COMMAND LOG").pack(fill="x", padx=16, pady=(10, 4))
        self.fw_out = ctk.CTkTextbox(log, height=120, font=self.f_mono_s, fg_color=INPUT,
                                     text_color=SOFT, border_width=0, corner_radius=8,
                                     wrap="word")
        self.fw_out.pack(fill="x", padx=12, pady=(0, 12))
        self.fw_out.tag_config("cmd", foreground=ACCENT_TEXT)
        self.fw_out.tag_config("ok", foreground=OPEN_C)
        self.fw_out.tag_config("err", foreground=RISK_C)
        self.fw_out.insert("end", "Commands run against Windows Firewall appear here.\n")
        self.fw_out.configure(state="disabled")

        card, bar, self.rules_tree = self.table_card(
            page, "Active block rules",
            [("RULE NAME", 320), ("PORT", 100), ("DIRECTION", 110), ("ACTION", 110)],
            "No rules created by PortSkanner.")
        card.pack(fill="both", expand=True)
        self.rules_tree.tag_configure("RULE", foreground=RISK_C)
        self.rules_count = self.text(bar, "", MUTED, self.f_mono_s)
        self.rules_count.pack(side="left", padx=10)

    def fw_log(self, cmd, out=None):
        self.fw_out.configure(state="normal")
        stamp = datetime.datetime.now().strftime("%H:%M:%S")
        self.fw_out.insert("end", f"[{stamp}] $ {cmd}\n", "cmd")
        if out is not None:
            ok = out.strip().endswith("Ok.")
            self.fw_out.insert("end", out.strip() + "\n", "ok" if ok else "err")
        self.fw_out.see("end")
        self.fw_out.configure(state="disabled")

    def update_fw_summary(self, *_):
        e = self.block_entry
        if e._invalid:
            e._invalid = False
            self.set_border(e, True)
        txt = e.get().strip()
        if txt.isdigit() and 1 <= int(txt) <= 65535:
            p = int(txt)
            self.fw_summary.configure(
                text=f"Blocks inbound TCP connections to port {p} ({service_name(p)}) on this PC.",
                text_color=SOFT)
            self.fw_warn.configure(
                text=f"▲  Port {p} is used by core Windows services - blocking it can break "
                     "networking or remote access." if p in CRITICAL_PORTS else "")
        else:
            self.fw_summary.configure(text="Enter a port from 1 to 65535.", text_color=MUTED)
            self.fw_warn.configure(text="")

    def read_port(self):
        try:
            port = int(self.block_entry.get().strip())
            if not 1 <= port <= 65535:
                raise ValueError
            return port
        except ValueError:
            self.block_entry._invalid = True
            self.set_border(self.block_entry, True)
            self.fw_summary.configure(text="▲  Enter a single port number from 1 to 65535.",
                                      text_color=RISK_C)
            self.block_entry.focus_set()
            return None

    def block_port(self):
        port = self.read_port()
        if port is None:
            return
        msg = f"Block inbound TCP port {port}?"
        if port in CRITICAL_PORTS:
            msg += (f"\n\nWARNING: {port} ({service_name(port)}) is used by important "
                    "services. Blocking it may break networking or remote access.")
        if messagebox.askyesno("Confirm", msg):
            self.fw_log(f"netsh advfirewall firewall add rule name=\"{RULE_PREFIX} {port}\" "
                        f"dir=in protocol=TCP localport={port} action=block", netsh(
                            "add", "rule", f"name={RULE_PREFIX} {port}", "dir=in",
                            "protocol=TCP", f"localport={port}", "action=block"))
            self.refresh_rules()

    def unblock_port(self):
        port = self.read_port()
        if port is not None:
            out = netsh("delete", "rule", f"name={RULE_PREFIX} {port}")
            name = RULE_PREFIX
            if "No rules match" in out:
                name = LEGACY_PREFIX
                out = netsh("delete", "rule", f"name={LEGACY_PREFIX} {port}")
            self.fw_log(f"netsh advfirewall firewall delete rule name=\"{name} {port}\"", out)
            self.refresh_rules()

    def refresh_rules(self):
        self.rules_loaded = True
        self.rules_count.configure(text="loading…")

        def work():
            out, name, found = netsh("show", "rule", "name=all", "dir=in"), None, []
            for line in out.splitlines():
                if line.startswith("Rule Name:"):
                    name = line.split(":", 1)[1].strip()
                elif (name and name.startswith((RULE_PREFIX, LEGACY_PREFIX))
                      and line.startswith("LocalPort:")):
                    found.append((name, line.split(":", 1)[1].strip()))
            self.q.put(("rules", found))

        threading.Thread(target=work, daemon=True).start()

    def show_rules(self, found):
        self.tree_clear(self.rules_tree)
        for i, (name, port) in enumerate(found):
            self.tree_insert(self.rules_tree, (name, port, "Inbound", "Block"), ("RULE",), i)
        self.sync_empty(self.rules_tree)
        self.rules_count.configure(text=f"{len(found)} rule{'s' * (len(found) != 1)}")

    def on_close(self):
        if self.engine:
            self.engine.stop.set()
        self.destroy()


if __name__ == "__main__":
    ctk.set_appearance_mode("dark")
    ctk.set_widget_scaling(UI_SCALE)
    ctk.set_window_scaling(UI_SCALE)
    App().mainloop()
