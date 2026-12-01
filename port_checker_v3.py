"""
Exposed Ports Discovery v3  -  dark terminal edition

Tabs:
  Scan       - multithreaded TCP scan of one host or a whole range (192.168.1.0/24)
               with OPEN / FILTERED / CLOSED status, live stats and CSV export
  Listening  - what listens on THIS PC, which program owns it, and whether it is
               exposed to the network (0.0.0.0) or localhost only
  Firewall   - block / unblock inbound TCP ports with Windows Firewall (needs admin)

Install:  python -m pip install customtkinter psutil     (psutil is optional)
Only scan networks you own or have permission to test.
"""
import csv
import ctypes
import datetime
import ipaddress
import itertools
import os
import queue
import re
import socket
import subprocess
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
APP_DIR = os.path.dirname(os.path.abspath(__file__))
SCAN_DIR = os.path.join(APP_DIR, "scans")
ICON_PATH = os.path.join(APP_DIR, "shield.ico")
RULE_PREFIX = "PortChecker Block"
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
                 3389: "rdp", 5432: "postgres", 5900: "vnc", 8080: "http-alt"}

# terminal palette
BG, PANEL, PANEL2, BORDER = "#0d1117", "#161b22", "#21262d", "#30363d"
FG, GRAY, BLUE = "#c9d1d9", "#8b949e", "#58a6ff"
GREEN, GREEN_BTN, GREEN_HOV = "#3fb950", "#238636", "#2ea043"
RED, RED_BTN, ORANGE, CYAN = "#f85149", "#da3633", "#f0883e", "#00b4d8"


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


# --------------------------------------------------------------------- app ---
class App(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("Exposed Ports Discovery")
        self.geometry("900x780")
        self.minsize(760, 640)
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
        # Font: Cascadia Mono (Windows 11 / Terminal) > JetBrains Mono > Consolas.
        # The SemiBold cut, when installed, gives the slightly heavier body text.
        have = set(tkfont.families(self))
        self.fam_bold = next((f for f in ("Cascadia Mono", "JetBrains Mono", "Consolas")
                              if f in have), "Consolas")
        semi = f"{self.fam_bold} SemiBold"
        self.fam_body = semi if semi in have else self.fam_bold
        self.mono = ctk.CTkFont(family=self.fam_body, size=13)
        self.mono_b = ctk.CTkFont(family=self.fam_bold, size=13, weight="bold")

        self.setup_tree_style()
        self.build_header()
        self.tabs = ctk.CTkTabview(
            self, fg_color=BG, text_color=FG,
            segmented_button_fg_color=PANEL, segmented_button_selected_color=GREEN_BTN,
            segmented_button_selected_hover_color=GREEN_HOV,
            segmented_button_unselected_color=PANEL,
            segmented_button_unselected_hover_color=PANEL2)
        self.tabs.pack(fill="both", expand=True, padx=10, pady=(0, 10))
        for name in ("Scan", "Listening", "Firewall"):
            self.tabs.add(name)
        self.build_scan_tab(self.tabs.tab("Scan"))
        self.build_listening_tab(self.tabs.tab("Listening"))
        self.build_firewall_tab(self.tabs.tab("Firewall"))
        self.update_cmd()

        self.protocol("WM_DELETE_WINDOW", self.on_close)
        self.poll()
        self.auto_tick()

    # ------------------------------------------------------------ styling ---
    def setup_tree_style(self):
        st = ttk.Style(self)
        st.theme_use("clam")
        st.configure("T.Treeview", background=PANEL, fieldbackground=PANEL,
                     foreground=FG, rowheight=29, borderwidth=0, font=(self.fam_body, 12))
        st.configure("T.Treeview.Heading", background=BG, foreground=BLUE,
                     relief="flat", font=(self.fam_bold, 12, "bold"), padding=(8, 8))
        st.map("T.Treeview", background=[("selected", "#1f3a5f")],
               foreground=[("selected", "#ffffff")])
        st.map("T.Treeview.Heading", background=[("active", BG)])
        st.layout("T.Treeview", [("Treeview.treearea", {"sticky": "nswe"})])

    def entry(self, parent, width, text=""):
        e = ctk.CTkEntry(parent, width=width, height=34, corner_radius=6, fg_color=BG,
                         border_color=BORDER, text_color=FG, font=self.mono)
        if text:
            e.insert(0, text)
        e.bind("<KeyRelease>", self.update_cmd)
        return e

    def button(self, parent, text, command, kind="neutral", width=90):
        colors = {"go": (GREEN_BTN, GREEN_HOV), "stop": (RED_BTN, RED),
                  "neutral": (PANEL2, BORDER)}[kind]
        return ctk.CTkButton(parent, text=text, command=command, width=width,
                             height=34, corner_radius=6,
                             fg_color=colors[0], hover_color=colors[1],
                             border_width=1, border_color=BORDER, text_color=FG,
                             font=self.mono_b)

    def build_header(self):
        head = ctk.CTkFrame(self, fg_color=PANEL, corner_radius=10,
                            border_width=1, border_color=BORDER)
        head.pack(fill="x", padx=10, pady=10)
        ctk.CTkLabel(head, text="port_scanner.py — exposed ports discovery",
                     text_color="#e6edf3",
                     font=ctk.CTkFont(family=self.fam_bold, size=15, weight="bold")
                     ).pack(side="left", padx=18, pady=14)

    # ---------------------------------------------------------- scan tab ---
    def build_scan_tab(self, tab):
        self.cmd_label = ctk.CTkLabel(tab, text="", text_color=GREEN, font=self.mono_b, anchor="w")
        self.cmd_label.pack(fill="x", padx=4, pady=(2, 6))

        # ---- settings card -------------------------------------------------
        form = ctk.CTkFrame(tab, fg_color=PANEL, border_width=1, border_color=BORDER)
        form.pack(fill="x", pady=(0, 8))
        form.grid_columnconfigure(6, weight=1)
        lab = lambda t: ctk.CTkLabel(form, text=t, text_color=GRAY, font=self.mono_b)

        lab("TARGET").grid(row=0, column=0, padx=(16, 8), pady=(14, 6), sticky="w")
        self.ip_entry = self.entry(form, 210, get_private_ip())
        self.ip_entry.grid(row=0, column=1, padx=4, pady=(14, 6), sticky="w")
        lab("THREADS").grid(row=0, column=2, padx=(20, 8), pady=(14, 6), sticky="w")
        self.threads_entry = self.entry(form, 70, "200")
        self.threads_entry.grid(row=0, column=3, padx=4, pady=(14, 6))
        lab("TIMEOUT (s)").grid(row=0, column=4, padx=(20, 8), pady=(14, 6), sticky="w")
        self.timeout_entry = self.entry(form, 70, "0.5")
        self.timeout_entry.grid(row=0, column=5, padx=(4, 16), pady=(14, 6))

        lab("PORTS").grid(row=1, column=0, padx=(16, 8), pady=6, sticky="w")
        self.mode_seg = ctk.CTkSegmentedButton(
            form, values=["Common", "All", "Custom"], command=self.on_mode, width=210,
            height=34, corner_radius=6, fg_color=BG, selected_color=GREEN_BTN,
            selected_hover_color=GREEN_HOV, unselected_color=BG,
            unselected_hover_color=PANEL2, text_color=FG, font=self.mono_b)
        self.mode_seg.set("Common")
        self.mode_seg.grid(row=1, column=1, padx=4, pady=6, sticky="w")
        self.custom_entry = ctk.CTkEntry(
            form, height=34, corner_radius=6, fg_color=BG, border_color=BORDER,
            text_color=FG, font=self.mono, placeholder_text="e.g. 80,443,8000-8100")
        self.custom_entry.grid(row=1, column=2, columnspan=4, padx=(20, 16), pady=6, sticky="ew")
        self.custom_entry.bind("<KeyRelease>", self.update_cmd)
        self.custom_entry.configure(state="disabled")

        lab("OPTIONS").grid(row=2, column=0, padx=(16, 8), pady=(6, 14), sticky="w")
        self.other_var = tk.BooleanVar(value=False)
        self.auto_var = tk.BooleanVar(value=False)
        cb = dict(fg_color=CYAN, hover_color=CYAN, border_color=BORDER,
                  text_color=FG, checkmark_color=BG, font=self.mono)
        opt = ctk.CTkFrame(form, fg_color="transparent")
        opt.grid(row=2, column=1, columnspan=5, padx=4, pady=(6, 14), sticky="w")
        ctk.CTkCheckBox(opt, text="Show filtered / closed", variable=self.other_var, **cb
                        ).pack(side="left", padx=(0, 24))
        ctk.CTkCheckBox(opt, text="Auto-scan every", variable=self.auto_var, **cb
                        ).pack(side="left", padx=(0, 8))
        self.interval_entry = self.entry(opt, 56, "5")
        self.interval_entry.pack(side="left")
        ctk.CTkLabel(opt, text="min", text_color=GRAY, font=self.mono).pack(side="left", padx=8)

        # ---- action bar: primary actions left, secondary right ----------------
        bar = ctk.CTkFrame(tab, fg_color="transparent")
        bar.pack(fill="x", pady=(0, 8))
        self.scan_btn = self.button(bar, "▶  SCAN", self.start_scan, "go", 130)
        self.scan_btn.pack(side="left", padx=(0, 8))
        self.button(bar, "■  STOP", self.stop_scan, "stop", 110).pack(side="left")
        self.button(bar, "Clear", self.clear_table, width=90).pack(side="right")
        self.button(bar, "Export CSV", self.export_csv, width=120).pack(side="right", padx=8)

        self.status_label = ctk.CTkLabel(tab, text="Ready.", text_color=GRAY,
                                         font=self.mono, anchor="w")
        self.status_label.pack(fill="x", padx=4, pady=(2, 4))

        holder = ctk.CTkFrame(tab, fg_color=PANEL, border_width=1, border_color=BORDER)
        holder.pack(fill="both", expand=True)
        self.tree = self.make_tree(holder, [("HOST", 190), ("PORT", 90),
                                            ("SERVICE", 190), ("STATUS", 120)])
        self.tree.tag_configure("OPEN", foreground=GREEN)
        self.tree.tag_configure("FILTERED", foreground=RED)
        self.tree.tag_configure("CLOSED", foreground=GRAY)

        self.summary_label = ctk.CTkLabel(tab, text="", text_color=GRAY, font=self.mono, anchor="w")
        self.summary_label.pack(fill="x", padx=4, pady=(6, 4))

        card = ctk.CTkFrame(tab, fg_color=PANEL, border_width=1, border_color=BORDER)
        card.pack(fill="x")
        left = ctk.CTkFrame(card, fg_color="transparent")
        left.pack(side="left", padx=14, pady=10)
        self.threads_label = ctk.CTkLabel(left, text="Threads: 0 active", text_color=FG,
                                          font=self.mono_b, anchor="w")
        self.threads_label.pack(anchor="w")
        self.elapsed_label = ctk.CTkLabel(left, text="Elapsed: 0.0s", text_color=FG,
                                          font=self.mono_b, anchor="w")
        self.elapsed_label.pack(anchor="w")
        right = ctk.CTkFrame(card, fg_color="transparent")
        right.pack(side="right", fill="x", expand=True, padx=14, pady=10)
        self.progress_label = ctk.CTkLabel(right, text="Progress: 0%", text_color=FG,
                                           font=self.mono_b, anchor="w")
        self.progress_label.pack(anchor="w")
        self.progress = ctk.CTkProgressBar(right, progress_color=CYAN, fg_color=PANEL2, height=10)
        self.progress.set(0)
        self.progress.pack(fill="x", pady=(6, 0))

    def make_tree(self, parent, columns):
        tree = ttk.Treeview(parent, columns=[c for c, _ in columns], show="headings",
                            style="T.Treeview", selectmode="browse")
        for name, width in columns:
            tree.heading(name, text=name, anchor="w")
            tree.column(name, width=width, anchor="w")
        sb = ctk.CTkScrollbar(parent, command=tree.yview, fg_color=PANEL,
                              button_color=BORDER, button_hover_color=GRAY)
        tree.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y", padx=(0, 2), pady=2)
        tree.pack(side="left", fill="both", expand=True, padx=2, pady=2)
        return tree

    def on_mode(self, value):
        self.custom_entry.configure(state="normal" if value == "Custom" else "disabled")
        self.update_cmd()

    def update_cmd(self, *_):
        mode = self.mode_seg.get().lower()
        ports = {"common": "common", "all": "1-65535"}.get(mode) \
            or (self.custom_entry.get().strip() or "custom")
        self.cmd_label.configure(
            text=f"$ scan --target {self.ip_entry.get().strip() or '?'} "
                 f"--ports {ports} --threads {self.threads_entry.get().strip() or '?'}")

    # ---------------------------------------------------------- scanning ---
    def start_scan(self, auto=False):
        if self.scanning:
            return
        try:
            targets = parse_targets(self.ip_entry.get())
            timeout = float(self.timeout_entry.get())
            if not 0.05 <= timeout <= 10:
                raise ValueError("Timeout must be between 0.05 and 10 seconds.")
            nthreads = int(self.threads_entry.get())
            if not 1 <= nthreads <= 1000:
                raise ValueError("Threads must be between 1 and 1000.")
            mode = self.mode_seg.get().lower()
            ports = (list(range(1, 65536)) if mode == "all" else
                     sorted(COMMON_PORTS) if mode == "common" else
                     parse_ports(self.custom_entry.get()))
        except ValueError as e:
            if not auto:
                messagebox.showerror("Invalid input", str(e) or "Check your numbers.")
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
        self.scan_btn.configure(state="disabled")
        self.status_label.configure(
            text=f"{'Auto-scan: ' if auto else ''}Scanning {len(targets)} host(s) "
                 f"across {len(ports)} port(s)...", text_color=GRAY)
        self.summary_label.configure(text="")
        eng = self.engine
        threading.Thread(target=lambda: (eng.run(), self.q.put(("done",))),
                         daemon=True).start()

    def stop_scan(self):
        if self.engine:
            self.engine.stop.set()

    def poll(self):
        try:
            while True:
                msg = self.q.get_nowait()
                if msg[0] == "row":
                    self.add_row(*msg[1:])
                elif msg[0] == "done":
                    self.finish_scan()
        except queue.Empty:
            pass
        if self.scanning and self.engine:
            e = self.engine
            frac = e.done / e.total if e.total else 1
            self.progress.set(frac)
            self.progress_label.configure(text=f"Progress: {frac * 100:.0f}%")
            self.threads_label.configure(text=f"Threads: {e.active} active")
            self.elapsed_label.configure(text=f"Elapsed: {time.monotonic() - self.t0:.1f}s")
        self.after(100, self.poll)

    def add_row(self, host, port, status):
        svc = service_name(port)
        self.rows.append((host, port, svc, status))
        self.tree.insert("", "end", values=(host, port, svc, status), tags=(status,))

    def clear_table(self):
        self.tree.delete(*self.tree.get_children())
        self.rows = []

    def finish_scan(self):
        e = self.engine
        elapsed = time.monotonic() - self.t0
        stopped = e.stop.is_set()
        self.scanning = False
        self.scan_btn.configure(state="normal")
        self.threads_label.configure(text="Threads: 0 active")
        self.elapsed_label.configure(text=f"Elapsed: {elapsed:.1f}s")
        if not stopped:
            self.progress.set(1)
            self.progress_label.configure(text="Progress: 100%")

        # sort rows by address then port
        self.rows.sort(key=lambda r: (int(ipaddress.ip_address(r[0])), r[1]))
        self.tree.delete(*self.tree.get_children())
        for host, port, svc, status in self.rows:
            self.tree.insert("", "end", values=(host, port, svc, status), tags=(status,))

        c = e.counts
        hosts_with_open = len({h for h, _ in e.open_found})
        self.status_label.configure(
            text="Scan stopped early." if stopped else "Scan complete.",
            text_color=ORANGE if stopped else GREEN)
        summary = (f"{'Stopped' if stopped else 'Scan complete'} — {len(e.targets)} host(s), "
                   f"{c['OPEN']} open, {c['FILTERED']} filtered, {c['CLOSED']} closed "
                   f"({hosts_with_open} host(s) with open ports, {elapsed:.1f}s)")

        target, ports, started = self.scan_meta
        key = (target, ports)
        found = set(e.open_found)
        prev = self.previous.get(key)
        if prev is not None and not stopped:
            new, gone = found - prev, prev - found
            if new:
                summary += "\n!! NEWLY OPEN: " + ", ".join(f"{h}:{p}" for h, p in sorted(new))
            if gone:
                summary += "\nClosed since last scan: " + ", ".join(f"{h}:{p}" for h, p in sorted(gone))
        if not stopped:
            self.previous[key] = found
        self.summary_label.configure(text=summary,
                                     text_color=RED if "NEWLY" in summary else GRAY)

        self.last_scan = (target, started, list(self.rows))
        try:
            os.makedirs(SCAN_DIR, exist_ok=True)
            safe = re.sub(r"[^0-9A-Za-z.]+", "_", target)
            path = os.path.join(SCAN_DIR, f"scan-{started:%Y-%m-%d_%H-%M-%S}-{safe}.txt")
            with open(path, "w", encoding="utf-8") as f:
                f.write(f"Target: {target}\nStarted: {started}\nElapsed: {elapsed:.1f}s\n"
                        f"Open: {c['OPEN']}  Filtered: {c['FILTERED']}  Closed: {c['CLOSED']}\n\n")
                f.writelines(f"{h}\t{p}\t{service_name(p)}\n" for h, p in sorted(found))
        except OSError:
            pass

    def export_csv(self):
        if not self.last_scan:
            messagebox.showinfo("Export", "Run a scan first.")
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

    def interval_ms(self):
        try:
            return max(1, int(float(self.interval_entry.get()))) * 60_000
        except ValueError:
            return 5 * 60_000

    def auto_tick(self):
        if self.auto_var.get():
            self.start_scan(auto=True)   # skipped if a scan is already running
        self.after(self.interval_ms(), self.auto_tick)

    # ----------------------------------------------------- listening tab ---
    def build_listening_tab(self, tab):
        row = ctk.CTkFrame(tab, fg_color="transparent")
        row.pack(fill="x", pady=(2, 8))
        self.button(row, "Refresh", self.refresh_listening, "go", 90).pack(side="left", padx=4)
        note = ("Programs on this PC that accept connections." if psutil else
                "Tip: python -m pip install psutil  to see the owning program.")
        ctk.CTkLabel(row, text=note, text_color=GRAY, font=self.mono).pack(side="left", padx=8)
        holder = ctk.CTkFrame(tab, fg_color=PANEL, border_width=1, border_color=BORDER)
        holder.pack(fill="both", expand=True)
        self.listen_tree = self.make_tree(holder, [("PORT", 80), ("SERVICE", 130),
                                                   ("EXPOSURE", 190), ("PROCESS", 230), ("PID", 80)])
        self.listen_tree.tag_configure("WARN", foreground=ORANGE)
        self.listen_tree.tag_configure("LOCAL", foreground=GRAY)
        self.listen_tree.tag_configure("IFACE", foreground=FG)
        self.listen_hint = ctk.CTkLabel(
            tab, text="Orange = reachable from other devices (unless the firewall blocks it).",
            text_color=GRAY, font=self.mono, anchor="w")
        self.listen_hint.pack(fill="x", padx=4, pady=(6, 0))

    def refresh_listening(self):
        self.listen_tree.delete(*self.listen_tree.get_children())
        try:
            rows = listening_ports()
        except Exception as e:  # psutil.AccessDenied, netstat failure...
            self.listen_hint.configure(
                text=f"Could not read listening ports: {e}  (try running as administrator)",
                text_color=RED)
            return
        self.listen_hint.configure(
            text="Orange = reachable from other devices (unless the firewall blocks it).",
            text_color=GRAY)
        for port, addr, name, pid in sorted(rows, key=lambda r: (r[1] not in ("0.0.0.0", "::"), r[0])):
            tag = ("WARN" if addr in ("0.0.0.0", "::") else
                   "LOCAL" if addr.startswith("127.") or addr == "::1" else "IFACE")
            self.listen_tree.insert("", "end", tags=(tag,),
                                    values=(port, service_name(port), exposure(addr), name, pid))

    # ------------------------------------------------------ firewall tab ---
    def build_firewall_tab(self, tab):
        if not is_admin():
            ctk.CTkLabel(tab, text="Not running as administrator: firewall changes will fail.",
                         text_color=ORANGE, font=self.mono).pack(anchor="w", padx=4, pady=(2, 0))
        row = ctk.CTkFrame(tab, fg_color="transparent")
        row.pack(fill="x", pady=8)
        self.block_entry = ctk.CTkEntry(row, width=130, fg_color=BG, border_color=BORDER,
                                        text_color=FG, font=self.mono, placeholder_text="Port number")
        self.block_entry.pack(side="left", padx=4)
        self.button(row, "Block", self.block_port, "stop", 80).pack(side="left", padx=4)
        self.button(row, "Unblock", self.unblock_port, width=80).pack(side="left", padx=4)
        self.button(row, "List my rules", self.list_rules, width=120).pack(side="left", padx=4)
        self.fw_out = ctk.CTkTextbox(tab, font=self.mono, fg_color=PANEL, text_color=FG,
                                     border_width=1, border_color=BORDER)
        self.fw_out.pack(fill="both", expand=True)

    def fw_log(self, text):
        self.fw_out.insert("end", text + "\n")
        self.fw_out.see("end")

    def read_port(self):
        try:
            port = int(self.block_entry.get().strip())
            if not 1 <= port <= 65535:
                raise ValueError
            return port
        except ValueError:
            messagebox.showerror("Invalid port", "Enter a single port number from 1 to 65535.")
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
            self.fw_log(f"Block {port}: " + netsh(
                "add", "rule", f"name={RULE_PREFIX} {port}", "dir=in", "protocol=TCP",
                f"localport={port}", "action=block"))

    def unblock_port(self):
        port = self.read_port()
        if port is not None:
            self.fw_log(f"Unblock {port}: " + netsh("delete", "rule", f"name={RULE_PREFIX} {port}"))

    def list_rules(self):
        out, name, found = netsh("show", "rule", "name=all", "dir=in"), None, []
        for line in out.splitlines():
            if line.startswith("Rule Name:"):
                name = line.split(":", 1)[1].strip()
            elif name and name.startswith(RULE_PREFIX) and line.startswith("LocalPort:"):
                found.append(f"{name}  ->  port {line.split(':', 1)[1].strip()}")
        self.fw_log("\n".join(found) if found else "No rules created by this app.")

    def on_close(self):
        self.stop_scan()
        self.destroy()


if __name__ == "__main__":
    ctk.set_appearance_mode("dark")
    ctk.set_widget_scaling(UI_SCALE)
    ctk.set_window_scaling(UI_SCALE)
    App().mainloop()
