
# PortSkanner

**PortSkanner** is a Python desktop application for discovering open TCP ports on a single host or a whole network range. It uses multithreading for fast scans and a CustomTkinter interface that shows each port's service, status, and risk level.

Exposed ports are one of the most common entry points for attackers. PortSkanner helps identify them early so they can be reviewed and closed before they are exploited.

![PortSkanner Scan view with example results](screenshots/scan-v3.3.png)

---

## Download & Run (Windows)

No Python needed:

1. Click the green **Code** button at the top of this page, then **Download ZIP**.
2. Extract the ZIP.
3. Double-click **`PortSkanner.exe`**.

> **"Windows protected your PC"?** The app isn't digitally signed, so Windows SmartScreen warns about it. Click **More info → Run anyway**.
>
> For the **Firewall** features, right-click `PortSkanner.exe` and choose **Run as administrator**.

Want to run it from source instead? See [Installation](#installation) below.

---

## Features

- **Fast multithreaded scanning** with configurable thread count and timeout
- **Port profiles** (e.g. Common ports) or custom port lists and ranges
- **Results table** with Host, Port, Service, Status, and Risk columns
- **Filters** for Open, Filtered, and Closed ports
- **Live summary** of open, high-risk, filtered, and closed ports, and exposed hosts
- **Fix advice** for every high-risk port: how to close it or secure it
- **Report** of the results, risks, and fixes, saved as HTML or PDF (PDF uses Microsoft Edge)
- **Devices view** listing the devices on your network with name, IP address, maker, and MAC address; scan any of them with one click
- **Device names and alerts**: name your devices and get told when a new one joins (checked every 5 minutes while the app is open)
- **Listening view** to inspect ports listening on the local machine
- **Firewall view** to block ports
- **Scan history** and **CSV export**
- **Auto-scan** at a set interval
- **Light / dark theme** and keyboard shortcuts

---

## Requirements

- Python 3.9 or later
- [CustomTkinter](https://github.com/TomSchimansky/CustomTkinter)

---

## Installation

1. Clone the repository:
   ```bash
   git clone https://github.com/iiBk001/PortSkanner.git
   cd PortSkanner
   ```

2. (Optional) Create and activate a virtual environment:
   ```bash
   python -m venv venv
   # Windows
   venv\Scripts\activate
   # Linux / macOS
   source venv/bin/activate
   ```

3. Install the dependencies:
   ```bash
   pip install customtkinter
   ```

4. Run the application:
   ```bash
   python portskanner.py
   ```

> The firewall features may require running the application as Administrator.

---

## How to Use

1. Enter a **target** IP address, hostname, or range.
2. Set the number of **threads** and the **timeout** in seconds.
3. Choose a **port profile**, or type your own ports (e.g. `21-23,80,443`).
4. Click **Start scan** or press **Enter**.
5. Click any row in the results to see service details and risk notes.
6. Export the results with **Export CSV** or **Ctrl + E**.

### Keyboard Shortcuts

| Key | Action |
|-----|--------|
| `Enter` | Start scan |
| `Esc` | Stop scan |
| `Ctrl + E` | Export CSV |
| `F5` | Refresh |
| `Ctrl + T` | Toggle light / dark theme |

---

## Disclaimer

PortSkanner is intended for **authorized use only**. Scan only networks and systems you own or have explicit permission to test. Unauthorized scanning may be illegal.

---

## Author

**Bader Khawaji** – Graduation project
