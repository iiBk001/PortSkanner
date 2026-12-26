"""
PortSkanner 3.0  -  exposed ports discovery (cyber ops UI)

Tabs:
  Scan       - multithreaded TCP scan of one host or a whole range (192.168.1.0/24)
               with OPEN / FILTERED / CLOSED status, live stats and CSV export
  Devices    - who else is on the same network: address, name and MAC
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
import gzip
import html
import http.client
import ipaddress
import json
import itertools
import os
import pathlib
import queue
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import tkinter as tk
import urllib.parse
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
KNOWN_PATH = os.path.join(APP_DIR, "portskanner_devices.json")   # device names, private
VENDOR_PATH = os.path.join(RES_DIR, "vendors.txt.gz")            # MAC prefix -> maker (IEEE)
KEEP_MINUTES = 15            # keep listing a device this long after its last answer
WATCH_MINUTES = 5            # how often to look for new devices in the background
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
VERSION = "3.3"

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
    9200: "Older Elasticsearch versions have no login - data can be read or wiped.",
    11211: "Memcached has no authentication and is abused for DDoS amplification.",
    27017: "MongoDB. Exposed instances are routinely wiped and held for ransom.",
    34567: "Cheap DVR/NVR service with well-known default-password flaws.",
    37777: "Dahua DVR/camera service. A frequent target of IoT botnets.",
}
HIGH_RISK = set(RISK_NOTES)

# How to close or secure each risky service. Shown in the details panel and the report.
_DVR = ["Change the default password and install the latest firmware.",
        "Turn off port forwarding and UPnP for it on the router.",
        "Keep cameras and recorders on a guest or separate network."]
RISK_FIXES = {
    21: ["Turn off the FTP server if you do not use it.",
         "Use SFTP (port 22) to transfer files instead.",
         "If it must stay, allow only trusted IP addresses."],
    23: ["Turn off Telnet in the device settings and use SSH instead.",
         "Change the device's default password.",
         "Install the latest firmware."],
    135: ["Do not stop the RPC service itself: Windows needs it.",
          "Block this port in the firewall if no other PC manages this one.",
          "Never forward port 135 on the router."],
    139: ["Turn off File and Printer Sharing if you do not share files.",
          "Turn off NetBIOS: network adapter > IPv4 > Advanced > WINS.",
          "Never forward port 139 on the router."],
    161: ["Turn off SNMP if nothing monitors this device.",
          "Replace the default 'public' community string.",
          "Use SNMPv3, which has passwords and encryption."],
    445: ["Turn off File and Printer Sharing if you do not share files.",
          "Make sure SMB 1.0 is off in 'Turn Windows features on or off'.",
          "Never forward port 445 on the router."],
    554: ["Set a strong password on the camera.",
          "Turn off RTSP in the camera settings if you do not use it.",
          "Keep cameras on a guest or separate network."],
    1433: ["Turn off TCP/IP in SQL Server Configuration Manager if only this PC uses it.",
           "Otherwise allow only the servers that need it in the firewall.",
           "Use strong passwords and turn off the 'sa' login."],
    1521: ["Allow only the servers that need it in the firewall.",
           "Limit clients with tcp.validnode_checking in sqlnet.ora.",
           "Lock or change the default accounts."],
    1883: ["Switch to MQTT over TLS (port 8883).",
           "Require a login (Mosquitto: allow_anonymous false).",
           "Keep the broker off the internet."],
    3306: ["Set bind-address = 127.0.0.1 in the MySQL config if only this PC uses it.",
           "Otherwise allow only the servers that need it in the firewall.",
           "Use strong passwords and no remote root login."],
    3389: ["Turn it off if unused: Settings > System > Remote Desktop.",
           "If you need it, keep Network Level Authentication on and use a strong password.",
           "Connect through a VPN; never forward port 3389 on the router."],
    5432: ["Set listen_addresses = 'localhost' in postgresql.conf if only this PC uses it.",
           "Otherwise limit who can connect in pg_hba.conf.",
           "Use strong passwords."],
    5900: ["Turn off the VNC server if you do not use it.",
           "Set a strong password and keep it updated.",
           "Connect through a VPN or SSH tunnel."],
    5985: ["If unused, stop the 'Windows Remote Management' service and disable it.",
           "Otherwise use the encrypted port 5986.",
           "Allow only admin PCs in the firewall."],
    6379: ["Set bind 127.0.0.1 and protected-mode yes in redis.conf.",
           "Set a password with requirepass or ACL users.",
           "Allow only the servers that need it in the firewall."],
    9200: ["Set xpack.security.enabled: true to require a login.",
           "Set network.host: 127.0.0.1 if only this PC uses it.",
           "Update to a supported version."],
    11211: ["Start it with -l 127.0.0.1 so only this PC can connect.",
            "Turn off UDP with -U 0.",
            "Never expose it to the internet."],
    27017: ["Set bindIp: 127.0.0.1 in mongod.conf if only this PC uses it.",
            "Set security.authorization: enabled and create users.",
            "Allow only the servers that need it in the firewall."],
    34567: _DVR,
    37777: _DVR,
}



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


# -------------------------------------------------------- network devices ---
def _ip32(ip):
    return struct.unpack("<I", socket.inet_aton(ip))[0]


def local_network(ip):
    """The IPv4 network this PC is on, or None when offline."""
    if ip.startswith("127."):
        return None
    mask = "255.255.255.0"
    if psutil:
        for addrs in psutil.net_if_addrs().values():
            for a in addrs:
                if a.address == ip and a.netmask:
                    mask = a.netmask
    net = ipaddress.ip_network(f"{ip}/{mask}", strict=False)
    if net.num_addresses > MAX_HOSTS:       # very large network: only look nearby
        net = ipaddress.ip_network(f"{ip}/24", strict=False)
    return net


def default_gateway(ip):
    """IP address of the router, or None."""
    row = (ctypes.c_uint32 * 14)()          # MIB_IPFORWARDROW, next hop is field 3
    try:
        if ctypes.windll.iphlpapi.GetBestRoute(
                ctypes.c_uint32(_ip32("8.8.8.8")), ctypes.c_uint32(_ip32(ip)), row) == 0:
            return socket.inet_ntoa(struct.pack("<I", row[3]))
    except (OSError, AttributeError):
        pass
    return None


def arp_lookup(ip, local_ip):
    """MAC address of a device on the local network, or None if nothing answers.
    ARP also finds devices that ignore ping, and needs no administrator rights."""
    buf, size = (ctypes.c_ubyte * 8)(), ctypes.c_ulong(8)
    rc = ctypes.windll.iphlpapi.SendARP(ctypes.c_uint32(_ip32(ip)), ctypes.c_uint32(_ip32(local_ip)),
                                        buf, ctypes.byref(size))
    mac = bytes(buf[:size.value])
    return mac.hex(":").upper() if rc == 0 and len(mac) == 6 and any(mac) else None


def is_private_mac(mac):
    """True for a made-up (locally administered) address, as phones use for privacy."""
    return bool(int(mac[:2], 16) & 2)


def clean_name(text):
    """Names come from other devices: keep them short, on one line and printable."""
    return "".join(c for c in " ".join(text.split()) if c.isprintable())[:60]


def _dns_name(data, pos):
    """Read a DNS name at pos -> (name, position after it)."""
    labels, end = [], None
    for _ in range(64):                     # bounded, so a pointer loop cannot hang us
        n = data[pos]
        if n >= 0xC0:
            end = end or pos + 2
            pos = (n & 0x3F) << 8 | data[pos + 1]
        elif n:
            labels.append(data[pos + 1:pos + 1 + n].decode("utf-8", "replace"))
            pos += n + 1
        else:
            return ".".join(labels), end or pos + 1
    raise ValueError("bad DNS name")


def mdns_name(ip, local_ip):
    """Ask a device for its own .local name (Android, Apple, printers, smart TVs)."""
    qname = b"".join(bytes([len(x)]) + x.encode()
                     for x in [*reversed(ip.split(".")), "in-addr", "arpa"]) + b"\0"
    query = struct.pack(">6H", 0, 0, 1, 0, 0, 0) + qname + struct.pack(">2H", 12, 0x8001)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        try:
            sock.bind((local_ip, 0))
            sock.settimeout(1.5)
            sock.sendto(query, (ip, 5353))
            data, sender = sock.recvfrom(4096)
            if sender[0] != ip:
                return ""
            questions, answers = struct.unpack(">2H", data[4:8])
            pos = 12
            for _ in range(questions):
                pos = _dns_name(data, pos)[1] + 4
            for _ in range(answers):
                pos = _dns_name(data, pos)[1]
                kind, _cls, _ttl, size = struct.unpack(">2HIH", data[pos:pos + 10])
                if kind == 12:              # PTR
                    return clean_name(_dns_name(data, pos + 10)[0].removesuffix(".local"))
                pos += 10 + size
        except (OSError, ValueError, IndexError, struct.error):
            pass
    return ""


def dns_name(ip):
    try:
        return clean_name(socket.gethostbyaddr(ip)[0].split(".")[0])
    except (OSError, UnicodeError):
        return ""


def upnp_details(ip, url):
    """Read the UPnP description a TV, speaker or router publishes -> (name, model)."""
    try:
        u = urllib.parse.urlsplit(url)
        if u.scheme != "http" or u.hostname != ip:      # only ever talk to that device
            return "", ""
        con = http.client.HTTPConnection(ip, u.port or 80, timeout=2)
        try:
            con.request("GET", (u.path or "/") + (f"?{u.query}" if u.query else ""))
            xml = con.getresponse().read(65536).decode("utf-8", "replace")
        finally:
            con.close()
    except (OSError, ValueError, http.client.HTTPException):
        return "", ""

    def tag(name):
        m = re.search(rf"<{name}>([^<]*)</{name}>", xml)
        return clean_name(html.unescape(m.group(1))) if m else ""

    return tag("friendlyName"), tag("modelName")


def upnp_search(local_ip, on_found):
    """Ask UPnP devices to announce themselves; calls on_found(ip, name, model)."""
    ask = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
           'MAN: "ssdp:discover"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n').encode()
    urls = set()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        try:
            sock.bind((local_ip, 0))
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local_ip))
            for _ in range(2):
                sock.sendto(ask, ("239.255.255.250", 1900))
            end = time.monotonic() + 3.5
            while (left := end - time.monotonic()) > 0:
                sock.settimeout(left)
                data, sender = sock.recvfrom(4096)
                m = re.search(rb"(?im)^location:\s*(\S+)", data)
                if m and len(urls) < 100:
                    urls.add((sender[0], m.group(1).decode("latin-1")))
        except OSError:                     # includes the timeout that ends the wait
            pass
    for ip, url in sorted(urls):
        name, model = upnp_details(ip, url)
        if name:
            on_found(ip, name, model)


def run_threads(func, items, limit):
    """Call func(item) for every item on daemon threads and wait for all of them."""
    todo = queue.SimpleQueue()
    items = list(items)
    for i in items:
        todo.put(i)

    def worker():
        while True:
            try:
                item = todo.get_nowait()
            except queue.Empty:
                return
            func(item)

    threads = [threading.Thread(target=worker, daemon=True)
               for _ in range(min(limit, len(items)))]
    for t in threads:
        t.start()
    for t in threads:
        t.join()


def find_devices(local_ip, net, emit):
    """Blocking. Calls emit(ip, {field: value}) as details about each device arrive."""
    upnp = threading.Thread(target=upnp_search, daemon=True, args=(
        local_ip, lambda ip, name, model: emit(ip, {"upnp": name, "model": model})))
    upnp.start()

    found, naming = set(), []

    def find_name(ip):
        name = mdns_name(ip, local_ip)
        if name:
            emit(ip, {"mdns": name})
            return
        name = dns_name(ip)
        if name:
            emit(ip, {"dns": name})

    def look(ip):
        mac = arp_lookup(ip, local_ip)
        if not mac:
            return
        found.add(ip)
        emit(ip, {"mac": mac})
        if ip == local_ip:
            emit(ip, {"dns": socket.gethostname()})
            return
        t = threading.Thread(target=find_name, args=(ip,), daemon=True)
        naming.append(t)
        t.start()                           # names are slow; do not hold up the search

    for _ in range(3):      # sleeping phones often miss a request, so ask the silent ones again
        run_threads(look, [str(h) for h in net.hosts() if str(h) not in found], 256)
    for t in naming:
        t.join()
    upnp.join()


# ----------------------------------------------- known devices and vendors ---
_vendors = None


def vendor_name(mac):
    """Maker of a network card, from the bundled IEEE list ('' if unknown or private)."""
    global _vendors
    if is_private_mac(mac):
        return ""
    if _vendors is None:
        try:
            with gzip.open(VENDOR_PATH, "rt", encoding="utf-8") as f:
                _vendors = dict(line.rstrip("\n").split("\t", 1) for line in f)
        except (OSError, EOFError, ValueError):
            _vendors = {}
    digits = mac.replace(":", "")
    for size in (9, 7, 6):                  # small blocks are carved out of bigger ones
        if digits[:size] in _vendors:
            name = _vendors[digits[:size]]
            short = re.sub(r"(?i)(,|\s)+(co|corp|corporation|inc|incorporated|ltd|limited|llc|"
                           r"gmbh|intl|company|technology|technologies|electronics)\b.*$", "", name)
            return clean_name(short or name)
    return ""


def load_known():
    """{"names": {mac: name}, "networks": {router: {mac: {"first": when, "new": bool}}}}"""
    known = {"names": {}, "networks": {}}
    try:
        with open(KNOWN_PATH, encoding="utf-8") as f:
            data = json.load(f)
        known["names"] = {str(k): str(v) for k, v in data["names"].items()}
        known["networks"] = {str(net): {str(mac): dict(d) for mac, d in macs.items()}
                             for net, macs in data["networks"].items()}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        pass
    return known


def save_known(known):
    """Write to a temporary file first, so a crash cannot lose the saved names."""
    tmp = KNOWN_PATH + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(known, f, indent=2, ensure_ascii=False)
        os.replace(tmp, KNOWN_PATH)
        return True
    except OSError:
        return False


# ------------------------------------------------------------------ report ---
REPORT_CSS = """
:root{color-scheme:light}*{box-sizing:border-box}
body{margin:0;background:#F4F6F9;color:#0F172A;font:15px/1.55 "Segoe UI",system-ui,sans-serif}
main{max-width:900px;margin:0 auto;padding:40px 28px}
h1{margin:0;font-size:30px}h2{margin:36px 0 12px;font-size:19px}h3{margin:0;font-size:16px}
.sub,.foot{color:#556171}.mono{font-family:"Cascadia Mono",Consolas,monospace}
.stats{display:flex;gap:12px;flex-wrap:wrap;margin-top:24px}
.stat{flex:1 1 120px;background:#fff;border:1px solid #DAE0E8;border-radius:10px;padding:12px 16px}
.stat b{display:block;font-size:26px;line-height:1.2}.open b{color:#047857}.risk b{color:#BE123C}
.filt b{color:#A15C07}
.item{background:#fff;border:1px solid #DAE0E8;border-radius:10px;padding:16px 18px;margin-bottom:12px;
break-inside:avoid}
.item p{margin:6px 0}.item ol{margin:6px 0 0;padding-left:22px}
.tag{display:inline-block;padding:1px 9px;border-radius:99px;background:#FFF1F3;color:#BE123C;
border:1px solid #F5C2CB;font-size:12px;font-weight:600;margin-left:8px}
table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #DAE0E8}
th,td{text-align:left;padding:8px 12px;border-bottom:1px solid #DAE0E8}
th{background:#F0F3F7;font-size:12px;color:#556171}tr{break-inside:avoid}.hi{color:#BE123C;font-weight:600}
.note{background:#FFF7E6;border:1px solid #F1D59C;border-radius:10px;padding:10px 16px;margin-top:20px}
.foot{margin-top:36px;font-size:13px;border-top:1px solid #DAE0E8;padding-top:14px}
@page{size:A4;margin:14mm}
@media print{body{background:#fff;-webkit-print-color-adjust:exact;print-color-adjust:exact}
main{padding:0;max-width:none}}
"""


def build_report(scan, names):
    """Self-contained HTML report. scan is App.last_scan; names maps an IP to a device name."""
    esc = lambda v: html.escape(str(v))
    counts = scan["counts"]
    opened = [r for r in scan["rows"] if r[3] == "OPEN"]
    risky = [r for r in opened if r[1] in HIGH_RISK]

    def who(host):
        name = names.get(host)
        return f' <bdi>({esc(name)})</bdi>' if name else ""

    out = [f'<!doctype html><html lang="en"><head><meta charset="utf-8">'
           f'<meta name="viewport" content="width=device-width,initial-scale=1">'
           f'<title>PortSkanner report - {esc(scan["target"])}</title><style>{REPORT_CSS}</style>'
           f'</head><body><main><h1>Network port report</h1><div class="sub">'
           f'<span class="mono">{esc(scan["target"])}</span>{who(scan["target"])} &middot; '
           f'{scan["started"]:%Y-%m-%d %H:%M} &middot; '
           f'{esc(ports_label(scan["ports"], scan["nports"])) if scan["ports"] else "Open ports only"} &middot; '
           f'{scan["elapsed"]:.1f} seconds</div><div class="stats">']
    for cls, n, label in (("open", counts.get("OPEN", 0), "Open"), ("risk", len(risky), "High risk"),
                          ("filt", counts.get("FILTERED", 0), "Filtered"),
                          ("", counts.get("CLOSED", 0), "Closed")):
        out.append(f'<div class="stat {cls}"><b>{n:,}</b>{label}</div>')
    out.append("</div>")
    if scan.get("stopped"):
        out.append('<div class="note">This scan was stopped early, so the results are incomplete.</div>')
    out.append("<h2>What to fix</h2>")
    if not risky:
        out.append('<div class="item">No open port is on the list of risky services.</div>')
    for host, port, svc, _status in risky:
        steps = "".join(f"<li>{esc(x)}</li>" for x in RISK_FIXES.get(port, ()))
        out.append(f'<div class="item"><h3><span class="mono">{esc(host)}:{port}</span> {esc(svc)}'
                   f'{who(host)}<span class="tag">High risk</span></h3>'
                   f"<p>{esc(RISK_NOTES[port])}</p><ol>{steps}</ol></div>")
    out.append("<h2>All open ports</h2>")
    if opened:
        out.append("<table><thead><tr><th>HOST</th><th>PORT</th><th>SERVICE</th><th>RISK</th></tr>"
                   "</thead><tbody>")
        for host, port, svc, _status in opened:
            risk = '<td class="hi">High</td>' if port in HIGH_RISK else "<td>Not listed</td>"
            out.append(f'<tr><td><span class="mono">{esc(host)}</span>{who(host)}</td>'
                       f'<td class="mono">{port}</td><td>{esc(svc)}</td>{risk}</tr>')
        out.append("</tbody></table>")
    else:
        out.append('<div class="item">No open ports were found.</div>')
    out.append(f'<div class="foot">Made with PortSkanner {VERSION}. "High risk" comes from a built-in '
               "list of services that are dangerous when exposed; it is not a vulnerability test. "
               "A port that is not listed is not proven safe. Filtered means no answer, usually "
               "because of a firewall.</div></main></body></html>")
    return "".join(out)


def html_to_pdf(page, path):
    """Print an HTML string to a PDF with Microsoft Edge, which Windows includes."""
    edge = next((e for e in (os.path.join(os.environ.get(v, ""), "Microsoft", "Edge", "Application",
                                          "msedge.exe")
                             for v in ("ProgramFiles(x86)", "ProgramFiles")) if os.path.isfile(e)), None)
    if not edge:
        raise OSError("Microsoft Edge was not found. Save the report as HTML instead.")
    tmp = tempfile.mkdtemp(prefix="portskanner_")
    try:
        src, pdf = os.path.join(tmp, "report.html"), os.path.join(tmp, "report.pdf")
        with open(src, "w", encoding="utf-8") as f:
            f.write(page)
        subprocess.run([edge, "--headless=new", "--disable-gpu", "--no-first-run",
                        "--no-pdf-header-footer", f"--user-data-dir={os.path.join(tmp, 'profile')}",
                        f"--print-to-pdf={pdf}", pathlib.Path(src).as_uri()],
                       capture_output=True, timeout=60, creationflags=subprocess.CREATE_NO_WINDOW)
        if not os.path.isfile(pdf):
            raise OSError("Edge could not make the PDF. Save the report as HTML instead.")
        shutil.copyfile(pdf, path)
    except subprocess.TimeoutExpired:
        raise OSError("Making the PDF took too long. Save the report as HTML instead.") from None
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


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
PAGES = (("Scan", "⌕"), ("Devices", "⊞"), ("Listening", "◎"), ("Firewall", "▣"), ("History", "≡"))
STATUS_MARK = {"OPEN": "●  OPEN", "FILTERED": "◐  FILTERED", "CLOSED": "○  CLOSED"}


class App(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("PortSkanner")
        sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
        w, h = min(1280, sw - 40), min(900, sh - 100)
        self.geometry(f"{w}x{h}+{max(0, (sw - w) // 2)}+{max(0, (sh - h) // 2 - 30)}")
        self.minsize(1120, 680)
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
        self.last_scan = None            # for the CSV export and the report
        self.previous = {}               # (target, ports) -> set of (host, port)
        self.filter = "All"
        self.row_n = 0
        self.risk_open = 0
        self.hosts_open = set()
        self.page = None
        self.listen_rows = []
        self.listen_loaded = self.rules_loaded = self.history_loaded = False
        self.history, self.hist_by_base = [], {}
        self.devices = {}                # ip -> {mac, upnp, model, mdns, dns}
        self.devices_loaded = self.finding = False
        self.dev_next = {}               # same, filled by the search that is running
        self.dev_ip = self.dev_net = self.dev_gateway = self.dev_key = self.dev_edit = None
        self.known = load_known()
        self.dev_error = ""
        self.admin = is_admin()
        self.motion = animations_enabled()
        self.local_ip = get_private_ip()
        self.pulse_on = False
        self.tile_counts = {}
        settings = self.load_ui_settings()
        self.watch = settings.get("watch") is not False
        self.theme = settings.get("theme", "dark")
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
        self.after(3000, self.watch_tick)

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
        data.update(theme=self.theme, watch=self.watch)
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
        self.end_rename(True)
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
        # CTkTextbox leaves a repeating timer behind when destroyed; its callback name can be
        # reused by a new widget, so cancel it (this app never uses after() with a lambda).
        for timer in self.tk.splitlist(self.tk.call("after", "info")):
            if "<lambda>" in str(self.tk.call("after", "info", timer)):
                self.tk.call("after", "cancel", timer)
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
        self.render_rows()
        self.set_tiles(self.tile_counts)
        self.progress.set(st["progress"])
        state_color = {"COMPLETE": OPEN_C, "STOPPED": FILTER_C, "LOADED": ACCENT}.get(st["state"], MUTED)
        self.set_state(st["state"], state_color, st["status"], SOFT)
        if self.devices_loaded:
            self.render_devices()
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
        self.build_devices_page(self.pages["Devices"])
        self.build_listening_page(self.pages["Listening"])
        self.build_firewall_page(self.pages["Firewall"])
        self.build_history_page(self.pages["History"])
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
        self.f_num = F(self.fam_head, 24, "bold")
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
        ctk.CTkFrame(side, fg_color="transparent", height=1).pack(fill="both", expand=True)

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
        self.end_rename(True)
        for p in self.pages.values():
            p.pack_forget()
        self.pages[name].pack(fill="both", expand=True, padx=28, pady=(22, 18))
        self.page = name
        for n, b in self.nav.items():
            on = n == name
            b.configure(fg_color=NAV_SEL if on else "transparent",
                        hover_color=NAV_SEL if on else HOVER,
                        text_color=ACCENT_TEXT if on else MUTED)
        if name == "Devices" and not self.devices_loaded:
            self.refresh_devices()
        elif name == "Listening" and not self.listen_loaded:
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
        elif self.page == "Devices":
            self.refresh_devices()
        elif self.page == "Listening":
            self.refresh_listening()
        elif self.page == "History":
            self.load_selected()

    def refresh_current(self):
        if self.page == "Devices":
            self.refresh_devices()
        elif self.page == "Listening":
            self.refresh_listening()
        elif self.page == "Firewall":
            self.refresh_rules()
        elif self.page == "History":
            self.load_history()

    # ---------------------------------------------------------- scan page ---
    def build_scan_page(self, page):
        actions = self.page_header(page, "Scan", "Probe a host or a whole range for open TCP ports.")
        self.button(actions, "Report", self.save_report, width=100).pack(side="right")
        self.button(actions, "Export CSV", self.export_csv, width=120).pack(side="right", padx=10)
        self.button(actions, "Clear", self.clear_table, width=90).pack(side="right")

        # ---- what to scan (first line), how to scan (second line) ---------------
        form = self.card(page)
        form.pack(fill="x", pady=(0, 14))
        grid = ctk.CTkFrame(form, fg_color="transparent")
        grid.pack(fill="x", padx=18, pady=(14, 0))
        grid.grid_columnconfigure(2, weight=1)

        def field(col, label, w, sticky="w"):
            self.caps(grid, label).grid(row=0, column=col, sticky="w", pady=(0, 4))
            w.grid(row=1, column=col, sticky=sticky, padx=(0, 14))
            return w

        self.ip_entry = field(0, "TARGET", self.entry(grid, 200, self.local_ip, "192.168.1.0/24"))
        self.profile = field(1, "PORT PROFILE", ctk.CTkOptionMenu(
            grid, values=list(PORT_PROFILES), command=self.on_mode, width=200, height=40,
            corner_radius=8, fg_color=MENU, button_color=MENU_BTN, button_hover_color=BORDER_HI,
            text_color=FG, dropdown_fg_color=PANEL, dropdown_hover_color=HOVER,
            dropdown_text_color=FG, font=self.f_ui_b, dropdown_font=self.f_ui,
            dynamic_resizing=False))
        self.profile.set("Common")
        self.custom_entry = field(2, "PORTS", self.entry(grid, 120, placeholder="80, 443, 8000-8100"),
                                  sticky="ew")
        self.scan_btn = self.button(grid, "▶  Start scan", self.toggle_scan, "primary", 150)
        self.scan_btn.grid(row=1, column=3)

        self.form_error = self.text(form, "", RISK_C, self.f_small, anchor="w")

        self.options = row = ctk.CTkFrame(form, fg_color="transparent")
        row.pack(fill="x", padx=18, pady=(12, 14))
        self.other_var = tk.BooleanVar(value=False)
        self.auto_var = tk.BooleanVar(value=False)
        cb = dict(fg_color=ACCENT, hover_color=ACCENT_HOV, border_color=BORDER_HI,
                  border_width=2, corner_radius=5, checkbox_width=20, checkbox_height=20,
                  text_color=SOFT, checkmark_color=ON_ACCENT, font=self.f_small)

        def small_entry(value):
            e = self.entry(row, 50, value)
            e.configure(height=32)
            return e

        ctk.CTkCheckBox(row, text="Show filtered / closed", variable=self.other_var, **cb
                        ).pack(side="left", padx=(0, 18))
        ctk.CTkCheckBox(row, text="Repeat every", variable=self.auto_var, width=100, **cb
                        ).pack(side="left", padx=(0, 8))
        self.interval_entry = small_entry("5")
        self.interval_entry.pack(side="left")
        self.text(row, "min", MUTED, self.f_small).pack(side="left", padx=(6, 0))
        self.text(row, "sec", MUTED, self.f_small).pack(side="right", padx=(6, 0))
        self.timeout_entry = small_entry("0.5")
        self.timeout_entry.pack(side="right")
        self.text(row, "Timeout", MUTED, self.f_small).pack(side="right", padx=(16, 8))
        self.threads_entry = small_entry("200")
        self.threads_entry.pack(side="right")
        self.text(row, "Threads", MUTED, self.f_small).pack(side="right", padx=(0, 8))

        self.on_mode("Common", focus=False)
        for e in (self.ip_entry, self.threads_entry, self.timeout_entry, self.custom_entry):
            e.bind("<KeyRelease>", self.clear_field_errors, add="+")

        # ---- live summary: one slim strip with the progress bar under it ---------
        strip = self.card(page)
        strip.pack(fill="x", pady=(0, 14))
        nums = ctk.CTkFrame(strip, fg_color="transparent")
        nums.pack(fill="x", padx=18, pady=(8, 4))
        self.tiles = {}
        for i, (key, label, color) in enumerate((
                ("OPEN", "OPEN", OPEN_C), ("RISK", "HIGH RISK", RISK_C),
                ("FILTERED", "FILTERED", FILTER_C), ("CLOSED", "CLOSED", MUTED),
                ("HOSTS", "HOSTS", ACCENT))):
            nums.grid_columnconfigure(i, weight=1, uniform="strip")
            cell = ctk.CTkFrame(nums, fg_color="transparent")
            cell.grid(row=0, column=i, sticky="w")
            self.tiles[key] = self.text(cell, "0", color, self.f_num)
            self.tiles[key].pack(side="left")
            self.caps(cell, label).pack(side="left", padx=(8, 0), pady=(4, 0))
        self.progress = ctk.CTkProgressBar(strip, progress_color=ACCENT, fg_color=PANEL_HEAD,
                                           height=4, corner_radius=2)
        self.progress.set(0)
        self.progress.pack(fill="x", padx=18, pady=(0, 12))

        self.alert = ctk.CTkFrame(page, fg_color=RISK_BG, corner_radius=10, border_width=1,
                                  border_color=RISK_BORDER)
        self.alert_label = self.text(self.alert, "", RISK_C, self.f_mono_s, anchor="w",
                                     justify="left", wraplength=900)
        self.alert_label.pack(fill="x", padx=14, pady=10)

        # ---- results + details ---------------------------------------------------
        self.results = ctk.CTkFrame(page, fg_color="transparent")
        self.results.pack(fill="both", expand=True)
        self.build_details(self.results)     # packed first, so the table takes what is left
        card, bar, self.tree = self.table_card(
            self.results, "Results",
            [("HOST", 135), ("PORT", 64), ("SERVICE", 110), ("STATUS", 135), ("RISK", 90)],
            "No results yet. Set a target and press Start scan.")
        card.pack(side="left", fill="both", expand=True)
        self.tree.tag_configure("OPEN", foreground=OPEN_C)
        self.tree.tag_configure("RISKY", foreground=RISK_C)
        self.tree.tag_configure("FILTERED", foreground=FILTER_C)
        self.tree.tag_configure("CLOSED", foreground=MUTED)
        self.filter_seg = self.segmented(bar, ["All", "Open", "Filtered", "Closed"],
                                         self.on_filter, 280)
        self.filter_seg.set(self.filter)
        self.filter_seg.pack(side="right")
        self.count_label = self.text(bar, "0 rows", MUTED, self.f_mono_s)
        self.count_label.pack(side="left", padx=10)
        self.tree.bind("<<TreeviewSelect>>", self.on_select)

    def build_details(self, parent):
        d = self.card(parent, width=300)
        d.pack(side="right", fill="y", padx=(14, 0))
        d.pack_propagate(False)
        self.text(d, "Details", FG, self.f_h2, anchor="w").pack(fill="x", padx=18, pady=(14, 6))
        self.det_empty = self.text(d, "Select a row to see its risk and how to fix it.",
                                   MUTED, self.f_ui, wraplength=250, justify="left", anchor="w")
        self.det_empty.pack(fill="x", padx=18)

        # action stays pinned to the bottom; only the text above it scrolls
        self.det_foot = ctk.CTkFrame(d, fg_color="transparent")
        self.det_block = self.button(self.det_foot, "Block port in firewall", self.block_selected,
                                     "outline", 250)
        self.det_block.pack(fill="x")
        self.det = ctk.CTkScrollableFrame(d, fg_color=PANEL, corner_radius=0,
                                          scrollbar_fg_color=PANEL, scrollbar_button_color=BORDER_HI,
                                          scrollbar_button_hover_color=MUTED)
        self.det_addr = self.text(self.det, "", FG, self.f_mono_l, anchor="w")
        self.det_addr.pack(fill="x")
        self.det_name = self.text(self.det, "", ACCENT_TEXT, self.f_ui, anchor="w")
        grid = ctk.CTkFrame(self.det, fg_color="transparent")
        grid.pack(fill="x", pady=(4, 0))
        self.det_vals = {}
        for r, key in enumerate(("SERVICE", "STATUS", "RISK")):
            self.caps(grid, key).grid(row=r, column=0, sticky="w", pady=1)
            v = self.text(grid, "", FG, self.f_mono_s, anchor="w")
            v.grid(row=r, column=1, sticky="w", padx=14, pady=1)
            self.det_vals[key] = v
        wrap = dict(wraplength=248, justify="left", anchor="w")
        self.det_note = self.text(self.det, "", SOFT, self.f_small, **wrap)
        self.det_note.pack(fill="x", pady=(8, 0))
        self.det_fix_head = self.caps(self.det, "HOW TO FIX IT")
        self.det_fix = self.text(self.det, "", FG, self.f_small, **wrap)
        self.det_other = self.text(self.det, "This port is on another device, so fix it there. The "
                                             "Firewall page only protects this PC.",
                                   MUTED, self.f_small, **wrap)
        self.selected_port = None

    def on_select(self, _e=None):
        sel = self.tree.selection()
        if not sel:
            self.det.pack_forget()
            self.det_foot.pack_forget()
            self.det_empty.pack(fill="x", padx=18)
            return
        host, port, svc, status_txt, _risk = self.tree.item(sel[0], "values")
        port, status = int(port), status_txt.split()[-1]
        self.selected_port = port
        self.det_empty.pack_forget()
        # a firewall rule here can only protect this PC, not the device that was scanned
        mine = host in (self.local_ip, self.dev_ip) or host.startswith("127.")
        self.det.pack_forget()              # the button must be packed first to keep its space
        self.det_foot.pack_forget()
        if mine:
            self.det_foot.pack(side="bottom", fill="x", padx=18, pady=(8, 16))
        self.det.pack(fill="both", expand=True, padx=(12, 6))
        self.det_addr.configure(text=f"{host}:{port}")
        name = self.device_name(host)
        self.det_name.configure(text=name)
        if name:
            self.det_name.pack(fill="x", after=self.det_addr)
        else:
            self.det_name.pack_forget()
        self.det_vals["SERVICE"].configure(text=svc)
        self.det_vals["STATUS"].configure(
            text=STATUS_MARK[status],
            text_color={"OPEN": OPEN_C, "FILTERED": FILTER_C}.get(status, MUTED))
        risky = port in HIGH_RISK
        self.det_vals["RISK"].configure(
            text=("▲  High" if status == "OPEN" else "△  High if opened") if risky
            else "—  Not on the risk list",
            text_color=(RISK_C if status == "OPEN" else FILTER_C) if risky else MUTED)
        note = RISK_NOTES.get(port)
        if not note:
            note = ("Nothing specific on record for this port. Close it if you don't need it."
                    if status == "OPEN" else
                    "Not reachable right now." if status == "CLOSED" else
                    "No answer - a firewall is probably dropping the traffic.")
        self.det_note.configure(text=note)
        if risky:
            self.det_fix.configure(
                text="\n".join(f"{i}. {step}" for i, step in enumerate(RISK_FIXES[port], 1)))
            self.det_fix_head.pack(fill="x", pady=(10, 2))
            self.det_fix.pack(fill="x")
        else:
            self.det_fix_head.pack_forget()
            self.det_fix.pack_forget()
        self.det_other.pack_forget()
        if not mine:
            self.det_other.pack(fill="x", pady=(10, 0))
        self.det._parent_canvas.yview_moveto(0)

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
        self.clear_field_errors()

    def field_error(self, widget, msg):
        widget._invalid = True
        self.set_border(widget, True)
        self.form_error.configure(text=f"▲  {msg}")
        self.form_error.pack(fill="x", padx=18, pady=(8, 0), before=self.options)
        widget.focus_set()

    def clear_field_errors(self, _e=None):
        if not self.form_error.cget("text"):
            return
        self.form_error.configure(text="")
        self.form_error.pack_forget()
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
        self.tree_insert(self.tree, self.row_values(r), ("RISKY" if r[3] == "OPEN" and r[1] in HIGH_RISK else r[3],), self.row_n)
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
        self.scan_btn.configure(text="■  Stop", fg_color=DANGER, hover_color=DANGER_HOV,
                                text_color=ON_DANGER)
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

    def toggle_scan(self):
        if self.scanning:
            self.stop_scan()
        else:
            self.start_scan()

    def stop_scan(self):
        if self.engine and self.scanning:
            self.engine.stop.set()
            self.scan_btn.configure(state="disabled", text="Stopping…")
            self.set_state("STOPPING", FILTER_C, "Stopping - waiting for open probes to finish…")

    def poll(self):
        devices_changed = False
        try:
            while True:
                msg = self.q.get_nowait()
                if msg[0] == "row":
                    self.add_row(*msg[1:])
                elif msg[0] == "done":
                    self.finish_scan()
                elif msg[0] == "rules":
                    self.show_rules(msg[1])
                elif msg[0] == "device":
                    self.dev_next.setdefault(msg[1], {}).update(msg[2])
                    devices_changed = True
                elif msg[0] == "devices_done":
                    self.finish_devices(*msg[1:])
                    devices_changed = True
                elif msg[0] == "report":
                    self.finish_report(*msg[1:])
        except queue.Empty:
            pass
        if devices_changed:
            self.render_devices()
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
        self.scan_btn.configure(state="normal", text="▶  Start scan", fg_color=ACCENT,
                                hover_color=ACCENT_HOV, text_color=ON_ACCENT)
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

        self.last_scan = {"target": target, "started": started, "elapsed": elapsed,
                          "ports": compress_ports(ports), "nports": len(ports), "counts": dict(c),
                          "rows": list(self.rows), "stopped": stopped}
        if not stopped:
            self.save_scan(target, started, elapsed, c, found, ports, self.rows)

    def export_csv(self):
        if not self.last_scan:
            self.set_state(self.state_label.cget("text"), self.dot.itemcget(self.dot_id, "fill"),
                           "Nothing to export yet - run a scan first.", FILTER_C)
            return
        target, started, rows = (self.last_scan[k] for k in ("target", "started", "rows"))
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

    def save_report(self):
        if not self.last_scan:
            self.set_state(self.state_label.cget("text"), self.dot.itemcget(self.dot_id, "fill"),
                           "Nothing to report yet - run a scan first.", FILTER_C)
            return
        scan = self.last_scan
        safe = re.sub(r"[^0-9A-Za-z.]+", "_", scan["target"])
        path = filedialog.asksaveasfilename(
            title="Save report", defaultextension=".html",
            filetypes=[("Web page", "*.html"), ("PDF", "*.pdf")],
            initialfile=f"report-{safe}-{scan['started']:%Y%m%d_%H%M}")
        if not path:
            return
        names = {h: self.device_name(h) for h in {r[0] for r in scan["rows"]} | {scan["target"]}}
        page = build_report(scan, names)
        self.status_label.configure(text="Making the report…", text_color=MUTED)

        def work():
            error = ""
            try:
                if path.lower().endswith(".pdf"):
                    html_to_pdf(page, path)
                else:
                    with open(path, "w", encoding="utf-8") as f:
                        f.write(page)
            except OSError as e:
                error = str(e)
            self.q.put(("report", path, error))

        threading.Thread(target=work, daemon=True).start()

    def finish_report(self, path, error):
        if error:
            self.status_label.configure(text=f"Report not saved: {error}", text_color=RISK_C)
            return
        self.status_label.configure(text=f"Report saved: {os.path.basename(path)}", text_color=OPEN_C)
        try:
            os.startfile(path)
        except OSError:                     # saved fine, there is just no app to show it
            pass

    def interval_ms(self):
        try:
            return max(1, int(float(self.interval_entry.get()))) * 60_000
        except ValueError:
            return 5 * 60_000

    def auto_tick(self):
        if self.auto_var.get():
            self.start_scan(auto=True)   # skipped if a scan is already running
        self.after(self.interval_ms(), self.auto_tick)

    # ------------------------------------------------------- devices page ---
    def build_devices_page(self, page):
        actions = self.page_header(page, "Devices", "Devices on the same network as this PC.")
        self.dev_scan = self.button(actions, "⌕  Scan ports", self.scan_device, "primary", 140)
        self.dev_scan.pack(side="right")
        self.dev_rename = self.button(actions, "Rename", self.start_rename, width=100)
        self.dev_rename.pack(side="right", padx=10)
        self.dev_btn = self.button(actions, "↻  Refresh", self.refresh_devices, width=130)
        self.dev_btn.pack(side="right")

        self.dev_alert = ctk.CTkFrame(page, fg_color=AMBER_BG, corner_radius=10, border_width=1,
                                      border_color=AMBER_BORDER)
        self.button(self.dev_alert, "I know them", self.accept_devices, width=120, height=32
                    ).pack(side="right", padx=12, pady=8)
        self.dev_alert_label = self.text(self.dev_alert, "", FILTER_C, self.f_ui, anchor="w",
                                         justify="left", wraplength=560)
        self.dev_alert_label.pack(side="left", fill="x", expand=True, padx=(14, 0), pady=8)

        self.text(page, "Double-click a device to scan its ports. Private MAC = the device hides its "
                        "real address, as most phones do.\nDevices that are asleep may not appear.",
                  MUTED, self.f_small, anchor="w", justify="left"
                  ).pack(side="bottom", fill="x", pady=(10, 0))
        self.dev_card, bar, self.dev_tree = self.table_card(
            page, "Connected devices",
            [("NAME", 185), ("IP ADDRESS", 135), ("INFO", 135), ("MAKER", 175), ("MAC ADDRESS", 190)],
            "Press Refresh to look for devices.")
        self.dev_card.pack(fill="both", expand=True)
        for tag, color in (("NEW", FILTER_C), ("KNOWN", ACCENT_TEXT), ("NAMED", FG), ("PLAIN", MUTED)):
            self.dev_tree.tag_configure(tag, foreground=color)
        self.dev_count = self.text(bar, "", MUTED, self.f_mono_s)
        self.dev_count.pack(side="left", padx=10)
        self.watch_var = tk.BooleanVar(value=self.watch)
        ctk.CTkSwitch(bar, text="Alert me about new devices", variable=self.watch_var,
                      command=self.on_watch, progress_color=ACCENT, button_color=FG,
                      button_hover_color=KNOB_HOV, fg_color=BORDER_HI, text_color=SOFT,
                      font=self.f_small).pack(side="right")
        self.dev_edit = None
        self.dev_tree.bind("<<TreeviewSelect>>", self.on_device_select)
        self.dev_tree.bind("<Double-1>", self.on_device_double)
        self.on_device_select()

    def shown_devices(self):
        """Last results merged with what the running search has found so far."""
        out = dict(self.devices)
        for ip, d in self.dev_next.items():
            if d.get("mac"):                # a UPnP reply can arrive before the ARP one
                old = out.get(ip, {})
                out[ip] = {**old, **d} if old.get("mac") == d["mac"] else dict(d)
        return out

    def device_name(self, ip):
        d = self.shown_devices().get(ip, {})
        return (self.known["names"].get(d.get("mac")) or d.get("upnp") or d.get("mdns")
                or d.get("dns") or "")

    def seen_devices(self):
        """Saved record of every device ever seen on the current network."""
        return self.known["networks"].get(self.dev_key, {})

    def refresh_devices(self, silent=False):
        """Search the network. silent = background check, only on a network seen before."""
        if self.finding:
            return
        ip = get_private_ip()               # may have changed since the app started
        net = local_network(ip)
        if net is None:
            if not silent:
                self.devices, self.dev_key = {}, None
                self.dev_net, self.dev_error = None, "This PC is not connected to a network."
                self.render_devices()
            return
        gateway = default_gateway(ip)
        if (net, gateway) != (self.dev_net, self.dev_gateway):
            self.devices, self.dev_key = {}, None       # different network: start clean
        self.dev_ip, self.dev_net, self.dev_gateway = ip, net, gateway
        self.dev_next, self.dev_error, self.finding = {}, "", True
        self.devices_loaded = self.devices_loaded or not silent
        saved = set(self.known["networks"])
        self.render_devices()

        def work():
            key, error = None, ""
            try:
                # the router's MAC tells networks apart: most homes share 192.168.1.x
                key = (gateway and arp_lookup(gateway, ip)) or str(net)
                if silent and key not in saved:
                    key = None
                else:
                    find_devices(ip, net, lambda dev, info: self.q.put(("device", dev, info)))
            except Exception as e:          # always report back, or Refresh stays disabled
                key, error = None, f"Could not search the network: {e}"
            self.q.put(("devices_done", key, error))

        threading.Thread(target=work, daemon=True).start()

    def finish_devices(self, key, error):
        self.finding, self.dev_error = False, error
        if key is None:                     # failed, or a silent check on an unknown network
            self.dev_next = {}
            if not error and self.page == "Devices":
                self.refresh_devices()
            return
        shown, t = self.shown_devices(), time.monotonic()
        answered = {ip for ip, d in self.dev_next.items() if d.get("mac")}
        macs = {self.dev_next[ip]["mac"] for ip in answered}
        for ip in answered:
            shown[ip]["seen"] = t
        self.devices = {ip: d for ip, d in shown.items() if ip in answered or
                        d["mac"] not in macs and t - d["seen"] < KEEP_MINUTES * 60}
        self.dev_next, self.dev_key, self.devices_loaded = {}, key, True
        first_time = key not in self.known["networks"]
        seen = self.known["networks"].setdefault(key, {})
        fresh = [ip for ip, d in self.devices.items() if d["mac"] not in seen]
        now = datetime.datetime.now().isoformat(timespec="seconds")
        for ip in fresh:
            # the first search is the starting point; only later arrivals count as new
            seen[self.devices[ip]["mac"]] = {"first": now, "new": not first_time}
        if fresh:
            self.store_known()
        if fresh and not first_time and self.watch:
            self.bell()
            self.set_state(self.state_label.cget("text"), self.dot.itemcget(self.dot_id, "fill"),
                           f"New on the network: {', '.join(self.device_name(i) or i for i in fresh)}",
                           FILTER_C)
            try:                            # flash the taskbar button if another app is in front
                ctypes.windll.user32.FlashWindow(int(self.wm_frame(), 16), True)
            except (OSError, ValueError, AttributeError):
                pass

    def store_known(self):
        if not save_known(self.known):
            self.status_label.configure(text="Could not save device names next to the app.",
                                        text_color=FILTER_C)

    def render_devices(self):
        if self.dev_edit:                   # redrawing would move the row being renamed
            return
        rows = sorted(self.shown_devices().items(), key=lambda d: ipaddress.ip_address(d[0]))
        seen, keep = self.seen_devices(), self.dev_tree.selection()
        self.tree_clear(self.dev_tree)
        new = []
        for i, (ip, d) in enumerate(rows):
            mac, name = d["mac"], self.device_name(ip)
            is_new = seen.get(mac, {}).get("new", False)
            role = ("●  This PC" if ip == self.dev_ip else
                    "◆  Router" if ip == self.dev_gateway else "")
            if is_new:
                new.append(f"{name} ({ip})" if name else ip)
            self.tree_insert(
                self.dev_tree,
                (name or "—", ip, "▲  New" if is_new else role or d.get("model") or "—",
                 vendor_name(mac) or ("Private MAC" if is_private_mac(mac) else "Unknown"), mac),
                ("NEW" if is_new else "KNOWN" if role else "NAMED" if name else "PLAIN",), i, iid=ip)
        self.dev_tree.selection_set([x for x in keep if self.dev_tree.exists(x)])
        self.dev_tree._empty.configure(
            text=self.dev_error or ("Searching the network…" if self.finding else
                                    "No devices found. Press Refresh to try again."))
        self.sync_empty(self.dev_tree)
        self.dev_btn.configure(state="disabled" if self.finding else "normal",
                               text="Searching…" if self.finding else "↻  Refresh")
        self.dev_count.configure(text=f"{len(rows)} on {self.dev_net}" if self.dev_net else "")
        if new:
            more = f" and {len(new) - 4} more" if len(new) > 4 else ""
            self.dev_alert_label.configure(
                text=f"▲  {len(new)} new on this network: {', '.join(new[:4])}{more}")
            self.dev_alert.pack(fill="x", pady=(0, 14), before=self.dev_card)
        else:
            self.dev_alert.pack_forget()
        glyph = dict(PAGES)["Devices"]
        self.nav["Devices"].configure(
            text=f"{glyph}    Devices" + (f"   ▲ {len(new)} new" if new else ""))
        self.on_device_select()

    def on_device_select(self, _e=None):
        state = "normal" if self.dev_tree.selection() else "disabled"
        self.dev_scan.configure(state=state)
        self.dev_rename.configure(state=state)

    def on_device_double(self, e):
        if self.dev_tree.identify_row(e.y):     # ignore headings and empty space
            self.scan_device()

    def scan_device(self):
        sel = self.dev_tree.selection()
        if not sel:
            return
        if self.scanning:
            self.status_label.configure(text="Stop the running scan first.", text_color=FILTER_C)
            return
        self.ip_entry.delete(0, "end")
        self.ip_entry.insert(0, sel[0])
        self.show_page("Scan")
        self.start_scan()

    def accept_devices(self):
        for d in self.seen_devices().values():
            d["new"] = False
        self.store_known()
        self.render_devices()

    def on_watch(self):
        self.watch = self.watch_var.get()
        self.save_ui_settings()

    def watch_tick(self):
        if self.watch and not self.scanning:
            self.refresh_devices(silent=True)
        self.after(WATCH_MINUTES * 60_000, self.watch_tick)

    def start_rename(self):
        """Edit the name in place, on top of its table cell."""
        sel = self.dev_tree.selection()
        if not sel or self.dev_edit:
            return
        ip = sel[0]
        self.dev_tree.see(ip)
        box = self.dev_tree.bbox(ip, "NAME")
        if not box:
            return
        e = tk.Entry(self.dev_tree, bg=INPUT, fg=FG, insertbackground=FG, relief="flat",
                     highlightthickness=2, highlightcolor=ACCENT, highlightbackground=ACCENT,
                     font=(self.fam_ui, -15))
        e.insert(0, self.device_name(ip))
        e.select_range(0, "end")
        e.place(x=box[0], y=box[1], width=box[2], height=box[3])
        self.dev_edit = (e, self.shown_devices()[ip]["mac"])
        e.bind("<Return>", lambda _e: self.end_rename(True))
        e.bind("<Escape>", lambda _e: self.end_rename(False))
        e.bind("<FocusOut>", lambda _e: self.end_rename(True))
        e.focus_set()

    def end_rename(self, save):
        if self.dev_edit:
            (e, mac), self.dev_edit = self.dev_edit, None
            name, before = clean_name(e.get()), self.known["names"].get(mac, "")
            e.destroy()
            detected = next((d.get("upnp") or d.get("mdns") or d.get("dns") or ""
                             for d in self.shown_devices().values() if d["mac"] == mac), "")
            if save and name != (before or detected):
                if name:
                    self.known["names"][mac] = name
                    if mac in self.seen_devices():      # naming a device means you know it
                        self.seen_devices()[mac]["new"] = False
                else:                                   # cleared: back to the detected name
                    self.known["names"].pop(mac, None)
                self.store_known()
            self.render_devices()
        return "break"                      # keep Enter / Esc from reaching the window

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
        started = datetime.datetime.fromisoformat(e["started"])
        self.last_scan = {"target": e["target"], "started": started, "elapsed": e["elapsed"],
                          "ports": e.get("ports"), "nports": e.get("nports"),
                          "counts": dict(e["counts"]), "rows": list(self.rows)}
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
