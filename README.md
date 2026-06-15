# 🛡 DSD — Defensive Security Dashboard

A desktop application for cybersecurity education and authorized defensive network assessments. Built with Python and PySide6.

> **Authorization Required:** Only use DSD on networks and systems you own or have explicit written permission to assess. Unauthorized scanning may violate computer-fraud laws.

---

## Features

- **Network Scanner** — Run Nmap scans against a target IP or CIDR range using built-in scan profiles. Displays discovered hosts, open ports, service versions, and plain-English explanations of each finding.
- **Packet Capture Analysis** — Load `.pcap` / `.pcapng` files and get protocol distribution, top talker statistics, traffic timeline, and automated findings.
- **Security Recommendations** — Automatically generated defensive recommendations (Critical / Warning / Info) from scan and capture results, with export to PDF, HTML, or Markdown.
- **Assessment History** — Unified log of all past scans and captures with detail view and per-record deletion.
- **Reports** — Export any assessment as a PDF, standalone HTML page, or Markdown document.
- **Theming** — Dark mode (Catppuccin Mocha) and light mode (Catppuccin Latte), persisted between sessions.

---

## Requirements

| Requirement | Version |
|---|---|
| Python | 3.10 or newer |
| Nmap | Any current release |
| Npcap *(Windows only)* | Latest — required by Scapy |

---

## Installation

### 1. Clone or unzip the project

```
project/
├── main.py
├── requirements.txt
└── dsd/
    ├── core/        # scanner, packet analyzer, database, reporter
    ├── ui/          # main window, pages, widgets
    └── utils/       # theme manager, helpers
```

### 2. Create a virtual environment

```bash
python -m venv venv
```

Activate it:

```bash
# Windows
venv\Scripts\activate

# macOS / Linux
source venv/bin/activate
```

### 3. Install Python dependencies

```bash
pip install -r requirements.txt
```

### 4. Install Nmap

The scanner tab requires Nmap to be installed on your system and available on your `PATH`.

**Windows:** Download and run the installer from https://nmap.org/download.html

**macOS:**
```bash
brew install nmap
```

**Linux:**
```bash
sudo apt install nmap      # Debian / Ubuntu
sudo dnf install nmap      # Fedora / RHEL
```

### 5. Windows only — Install Npcap

Scapy (used for packet capture analysis) requires Npcap on Windows.
Download it from https://npcap.com and run the installer.

---

## Running

```bash
python main.py
```

On first launch, DSD creates its database automatically at `~/.dsd/dsd.db`.

---

## Scan Profiles

| Profile | Nmap flags | Description |
|---|---|---|
| Host Discovery | `-sn` | Find live hosts — no port scan |
| Quick Scan | `-F` | Top 100 ports, fast and low-noise |
| Service Detection | `-sV --version-intensity 5` | Identify services and versions on open ports |
| Full Port Scan | `-p- -sV` | All 65,535 ports with service detection — thorough but slow |

---

## Project Structure

```
dsd/
├── __init__.py
├── core/
│   ├── database.py          SQLite manager (~/.dsd/dsd.db)
│   ├── scanner.py           Nmap wrapper and result parser
│   ├── packet_analyzer.py   Scapy-based pcap analysis
│   ├── recommendations.py   Recommendation engine
│   └── reporter.py          PDF / HTML / Markdown report generation
├── ui/
│   ├── main_window.py       App window and sidebar navigation
│   ├── pages/
│   │   ├── dashboard.py     Overview with stat cards
│   │   ├── scanner.py       Network scanner page
│   │   ├── capture.py       Packet capture page
│   │   ├── recommendations.py  Recommendations page
│   │   ├── history.py       Assessment history page
│   │   └── settings.py      Theme and data settings
│   └── widgets/
│       └── common.py        Shared widgets (StatCard, SeverityBadge, etc.)
└── utils/
    ├── theme.py             Catppuccin theme system and ThemeManager
    └── helpers.py           Utility functions (human_bytes, format_dt, etc.)
```

---

## Data Storage

All data is stored locally in a SQLite database at `~/.dsd/dsd.db` (or `C:\Users\<you>\.dsd\dsd.db` on Windows). No data is sent to any server.

You can open the data folder directly from **Settings → Open Data Folder**, or wipe everything with **Settings → Clear All Data** (application settings such as your theme preference are preserved).

---

## Troubleshooting

**`nmap` not found**
Ensure Nmap is installed and on your system PATH. On Windows, re-run the Nmap installer and check the option to add Nmap to PATH, then restart your terminal.

**Scapy / packet capture errors on Windows**
Install Npcap from https://npcap.com. If you already have WinPcap installed, uninstall it first.

**PySide6 fails to start on Linux**
You may be missing a Qt dependency:
```bash
sudo apt install libxcb-cursor0
```

**Permission errors running Scapy on Linux**
Scapy needs raw socket access. Either run with `sudo`, or grant the capability to Python:
```bash
sudo setcap cap_net_raw=eip $(which python3)
```

---

## License

MIT License — see `LICENSE` for details.

---

## Disclaimer

DSD is intended for defensive security education and authorized assessments only. The authors accept no responsibility for misuse. Always obtain written permission before scanning any network or system you do not own.
