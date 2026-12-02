# MAC Vendor Scanner

A LAN scanner for devices matching a specific vendor MAC prefix — useful for finding all devices from a particular manufacturer (Fanvil, Axis, Shelly, Ubiquiti, etc.) on your network. Ships with both a GUI application and an interactive CLI.

## Features

- **GUI application** (`mac_scanner_gui.py`, PyQt6) — installable to your app menu
- **Interactive CLI** (`mac_scanner.py`) — same features in the terminal
- Auto-detects network interfaces and subnets
- **Scan all devices** — leave the prefix blank to list every device found
- Accepts MAC prefix in any format (`0c38ab`, `0C:38:AB`, `0c-38-ab`)
- **Named vendors** — save a prefix under a name (e.g. Fanvil) and scan for it by name, in both the CLI and GUI
- Shows IP, MAC, hostname, and vendor for each match
- Works with `ip addr` or `ifconfig` (auto-fallback)
- **No sudo prompt at scan time** — the installer creates a scoped sudoers rule allowing only `nmap -sn`

## Requirements

- Linux with `nmap` (`sudo pacman -S nmap` / `sudo apt install nmap`)
- GUI: Python 3 with PyQt6
- CLI: Python 3.6+ (standard library only)
- `sudo` access **once**, to run the installer

## Install (GUI app + passwordless scans)

Run the installer once with sudo:

```bash
cd mac-scanner
sudo ./install.sh
```

The installer:

1. Copies the app to `/opt/mac-scanner`
2. Installs the icon and an applications-menu entry ("MAC Vendor Scanner")
3. Creates `/etc/sudoers.d/mac-scanner` allowing **only** `nmap -sn <subnet>` to run without a password — no other root access is granted

After that, launch **MAC Vendor Scanner** from your app menu (or run `mac-scanner` in a terminal) and scan without any password prompt.

## Usage

### GUI

Launch from the app menu, pick an interface, then click **Scan**. The prefix is optional:

- **Blank prefix** — lists every device on the subnet
- **Prefix typed** — filters by that MAC prefix
- **Saved vendor picked** from the dropdown — filters by that vendor's prefix

Use the **Manage…** button to add, name, or remove saved vendors. Press Enter in the prefix field to scan, or click the button again to cancel.

### CLI

```bash
python3 mac_scanner.py
```

(The CLI still prompts for your sudo password; the GUI does not.)

Pick a scan mode first — all devices, a typed prefix, a saved vendor, or manage the saved list:

```
Scan mode:

  [1] All devices (no vendor filter)
  [2] Filter by vendor MAC prefix
  [3] Filter by a saved vendor
  [4] Manage saved vendors
```

## Saved Vendors

Both the GUI and CLI share a saved-vendor list stored in
`~/.config/mac-scanner/vendors.json`. A saved vendor is a friendly name
mapped to a MAC prefix of 4-6 hex characters (the first 2-3 octets):

- **GUI** — *Manage…* button: add named vendors, remove them, and pick them from the dropdown
- **CLI** — mode [4] adds and deletes vendors, mode [3] scans by saved vendor, or just type the vendor's name at the prefix prompt and it resolves automatically

## Uninstall

```bash
sudo rm -rf /opt/mac-scanner
sudo rm /usr/local/bin/mac-scanner
sudo rm /usr/share/applications/mac-scanner.desktop
sudo rm /usr/share/icons/hicolor/scalable/apps/mac-scanner.svg
sudo rm /etc/sudoers.d/mac-scanner
rm -r ~/.config/mac-scanner   # optional: removes your saved vendors
```

```
╔══════════════════════════════════════╗
║       MAC Vendor Scanner v1.1        ║
╚══════════════════════════════════════╝

Detected interfaces:

  [1] ens18            10.10.2.50         (10.10.2.0/24)
  [2] ens19            172.16.1.1         (172.16.1.0/24)

Select interface [1-2]: 1

  → Scanning ens18 (10.10.2.0/24)

Scan mode:

  [1] All devices (no vendor filter)
  [2] Filter by vendor MAC prefix
  [3] Filter by a saved vendor
  [4] Manage saved vendors

Select mode [1-4]: 3

Saved vendors:

  [1] Fanvil    0C:38:3E
  [2] Shelly    34:94:54

Select vendor [1-2]: 1
  → Filtering by: 0C:38:3E

Scanning 10.10.2.0/24 for devices with MAC starting 0C:38:3E ...

Found 3 device(s):

  IP                 MAC                  Hostname                  Vendor
  ────────────────── ──────────────────── ───────────────────────── ────────────────────
  10.10.2.138        0C:38:3E:2F:**:**   —                         Fanvil Technology
  10.10.2.121        0C:38:3E:1B:**:**   —                         Fanvil Technology
  10.10.2.139        0C:38:3E:44:**:**   —                         Fanvil Technology
```

## Common Vendor Prefixes

| Vendor | Prefix |
|--------|--------|
| Fanvil | `0C:38:3E` |
| Axis | `B8:A4:4F`, `AC:CC:8E` |
| Shelly | `34:94:54`, `98:CD:AC`, `C8:2B:96` |
| Ubiquiti | `FC:EC:DA`, `78:8A:20` |
| Hikvision | `C0:56:E3`, `44:19:B6` |
| Dahua | `3C:EF:8C`, `A0:BD:1D` |
| Yealink | `80:5E:C0` |

## License

MIT
