#!/usr/bin/env python3
"""
MAC Vendor Scanner
Scans a local subnet and lists devices — every device, or only those
matching a vendor MAC prefix (typed directly or picked from your saved
vendors). Uses nmap under the hood with a clean interactive CLI.
"""

import subprocess
import re
import sys
import getpass
import ipaddress

from vendor_store import add_vendor, load_vendors, remove_vendor, resolve_prefix


def get_interfaces():
    """Parse ifconfig output to get interface names and IPv4 addresses."""
    try:
        result = subprocess.run(["ifconfig"], capture_output=True, text=True, check=True)
    except FileNotFoundError:
        # Fall back to ip addr on systems without ifconfig
        try:
            result = subprocess.run(["ip", "-4", "addr", "show"], capture_output=True, text=True, check=True)
            return _parse_ip_addr(result.stdout)
        except FileNotFoundError:
            print("Error: Neither 'ifconfig' nor 'ip' found.")
            sys.exit(1)

    return _parse_ifconfig(result.stdout)


def _parse_ifconfig(output):
    """Parse ifconfig output into a list of (interface, ip, netmask) tuples."""
    interfaces = []
    current_iface = None

    for line in output.splitlines():
        # Interface line (not indented)
        iface_match = re.match(r'^(\S+?):\s', line)
        if iface_match:
            current_iface = iface_match.group(1)

        # IPv4 address line
        ip_match = re.search(r'inet\s+(\d+\.\d+\.\d+\.\d+)', line)
        mask_match = re.search(r'netmask\s+(\S+)', line)
        if ip_match and current_iface:
            ip = ip_match.group(1)
            netmask = mask_match.group(1) if mask_match else "255.255.255.0"
            if ip != "127.0.0.1":
                interfaces.append((current_iface, ip, netmask))

    return interfaces


def _parse_ip_addr(output):
    """Parse 'ip addr' output as fallback."""
    interfaces = []
    current_iface = None

    for line in output.splitlines():
        iface_match = re.match(r'^\d+:\s+(\S+?):', line)
        if iface_match:
            current_iface = iface_match.group(1)

        ip_match = re.search(r'inet\s+(\d+\.\d+\.\d+\.\d+)/(\d+)', line)
        if ip_match and current_iface:
            ip = ip_match.group(1)
            cidr = ip_match.group(2)
            if ip != "127.0.0.1":
                # Convert CIDR to netmask for consistency
                netmask = str(ipaddress.IPv4Network(f"0.0.0.0/{cidr}").netmask)
                interfaces.append((current_iface, ip, netmask))

    return interfaces


def netmask_to_cidr(netmask):
    """Convert dotted netmask or hex netmask to CIDR prefix length."""
    if netmask.startswith("0x"):
        # Hex netmask (e.g., 0xffffff00)
        mask_int = int(netmask, 16)
    else:
        # Dotted decimal
        try:
            parts = netmask.split(".")
            mask_int = 0
            for part in parts:
                mask_int = (mask_int << 8) | int(part)
        except (ValueError, IndexError):
            return 24  # Default fallback

    return bin(mask_int).count("1")


def calc_subnet(ip, netmask):
    """Calculate the network address in CIDR notation."""
    cidr = netmask_to_cidr(netmask)
    network = ipaddress.IPv4Network(f"{ip}/{cidr}", strict=False)
    return str(network)


def run_scan(subnet, mac_prefix, sudo_pass):
    """Run nmap scan; filter by MAC prefix unless mac_prefix is None (all devices)."""
    cmd = f"sudo -S nmap -sn {subnet}"

    proc = subprocess.Popen(
        cmd,
        shell=True,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    stdout, stderr = proc.communicate(input=sudo_pass + "\n")

    if proc.returncode != 0:
        # Filter out the password prompt from stderr
        err_lines = [l for l in stderr.splitlines() if "password" not in l.lower()]
        if err_lines:
            print(f"\n[!] nmap error:\n{''.join(err_lines)}")
        return []

    # Parse: pair each IP with its MAC, filter by prefix (None = keep all)
    results = []
    current_ip = None
    current_host = None
    current_mac = None
    current_vendor = None

    def flush_host():
        """Emit the pending host (if any) and reset the block."""
        nonlocal current_ip, current_host, current_mac, current_vendor
        if current_ip is None:
            return
        if mac_prefix is None or (current_mac and current_mac.startswith(mac_prefix)):
            results.append({
                "ip": current_ip,
                "hostname": current_host,
                "mac": current_mac,
                "vendor": current_vendor or "",
            })
        current_ip = None
        current_host = None
        current_mac = None
        current_vendor = None

    for line in stdout.splitlines():
        report_match = re.search(r'Nmap scan report for\s+(?:(\S+)\s+\()?(\d+\.\d+\.\d+\.\d+)', line)
        if report_match:
            flush_host()
            current_host = report_match.group(1)  # hostname or None
            current_ip = report_match.group(2)
            continue

        mac_match = re.search(r'MAC Address:\s+([0-9A-F:]+)\s*\(?(.*?)\)?$', line, re.IGNORECASE)
        if mac_match and current_ip:
            current_mac = mac_match.group(1).upper()
            current_vendor = mac_match.group(2).rstrip(")")

    flush_host()

    return results


def choose_scan_mode():
    """Ask what to scan for. Returns 1-4."""
    print("\nScan mode:\n")
    print("  [1] All devices (no vendor filter)")
    print("  [2] Filter by vendor MAC prefix")
    print("  [3] Filter by a saved vendor")
    print("  [4] Manage saved vendors")
    print()

    while True:
        choice = input("Select mode [1-4]: ").strip()
        if choice in ("1", "2", "3", "4"):
            return int(choice)
        print("  Invalid selection, try again.")


def pick_saved_vendor():
    """Choose a saved vendor by number. Returns its MAC prefix or None."""
    vendors = load_vendors()
    if not vendors:
        print("  No saved vendors yet — add some first (option 4).")
        return None

    names = sorted(vendors, key=str.lower)
    width = max(len(name) for name in names)

    print("\nSaved vendors:\n")
    for i, name in enumerate(names, 1):
        print(f"  [{i}] {name:<{width}}  {vendors[name]}")

    while True:
        choice = input(f"\nSelect vendor [1-{len(names)}] (blank to go back): ").strip()
        if not choice:
            return None
        try:
            idx = int(choice) - 1
        except ValueError:
            print("  Invalid selection, try again.")
            continue
        if 0 <= idx < len(names):
            return vendors[names[idx]]
        print("  Invalid selection, try again.")


def manage_vendors():
    """Add and delete saved vendors. Returns to the caller when done."""
    while True:
        vendors = load_vendors()
        names = sorted(vendors, key=str.lower)

        print("\n── Saved vendors ──\n")
        if vendors:
            width = max(len(name) for name in names)
            for i, name in enumerate(names, 1):
                print(f"  [{i}] {name:<{width}}  {vendors[name]}")
        else:
            print("  (none saved yet)")
        print("\n  [a] add    [d] delete    [b] back")

        choice = input("\nChoice: ").strip().lower()

        if choice == "b":
            return

        if choice == "a":
            name = input("Vendor name (e.g. Fanvil): ").strip()
            prefix = input("MAC prefix, first 2-3 octets (e.g. 0c383e): ").strip()
            clean, norm, err = add_vendor(name, prefix)
            if err:
                print(f"  [!] {err}")
            else:
                print(f"  Saved: {clean} → {norm}")

        elif choice == "d":
            if not vendors:
                print("  Nothing to delete.")
                continue
            pick = input("Number to delete: ").strip()
            try:
                name = names[int(pick) - 1]
            except (ValueError, IndexError):
                print("  Invalid selection.")
                continue
            if remove_vendor(name):
                print(f"  Deleted: {name}")
            else:
                print("  [!] Delete failed.")

        else:
            print("  Invalid choice.")


def main():
    print("╔══════════════════════════════════════╗")
    print("║       MAC Vendor Scanner v1.1        ║")
    print("╚══════════════════════════════════════╝")
    print()

    # --- Step 1: Discover interfaces ---
    interfaces = get_interfaces()

    if not interfaces:
        print("[!] No active network interfaces found.")
        sys.exit(1)

    print("Detected interfaces:\n")
    for i, (iface, ip, mask) in enumerate(interfaces, 1):
        subnet = calc_subnet(ip, mask)
        print(f"  [{i}] {iface:<16} {ip:<18} ({subnet})")

    print()

    # --- Step 2: Select interface ---
    while True:
        choice = input(f"Select interface [1-{len(interfaces)}]: ").strip()
        try:
            idx = int(choice) - 1
            if 0 <= idx < len(interfaces):
                break
        except ValueError:
            pass
        print("  Invalid selection, try again.")

    iface, ip, mask = interfaces[idx]
    subnet = calc_subnet(ip, mask)
    print(f"\n  → Scanning {iface} ({subnet})\n")

    # --- Step 3: scan mode / vendor filter ---
    mac_prefix = None

    while True:
        mac_prefix = None
        mode = choose_scan_mode()

        if mode == 1:  # all devices, no filter
            break

        if mode == 2:  # raw prefix (a saved vendor's name works too)
            while True:
                raw = input("Enter vendor MAC prefix or saved name (e.g. 0c38ab, Fanvil): ").strip()
                mac_prefix = resolve_prefix(raw)
                if mac_prefix:
                    break
                print("  Invalid prefix. Enter 4-6 hex characters (the first 2-3 octets) "
                      "or a saved vendor name.")
            break

        if mode == 3:  # saved vendor
            mac_prefix = pick_saved_vendor()
            if mac_prefix:
                break
            continue

        manage_vendors()  # mode 4: loop back to the mode menu

    if mac_prefix:
        print(f"  → Filtering by: {mac_prefix}\n")
    else:
        print("  → No filter: listing every device found\n")

    # --- Step 4: sudo password ---
    sudo_pass = getpass.getpass("[sudo] password: ")

    # --- Step 5: Scan ---
    if mac_prefix:
        print(f"\nScanning {subnet} for devices with MAC starting {mac_prefix} ...")
    else:
        print(f"\nScanning {subnet} for all devices ...")
    print("This may take a moment.\n")

    results = run_scan(subnet, mac_prefix, sudo_pass)

    # --- Step 6: Results ---
    if not results:
        if mac_prefix:
            print(f"No devices found with MAC prefix {mac_prefix}")
        else:
            print("No devices found on this subnet.")
        return

    print(f"Found {len(results)} device(s):\n")
    print(f"  {'IP':<18} {'MAC':<20} {'Hostname':<25} {'Vendor'}")
    print(f"  {'─'*18} {'─'*20} {'─'*25} {'─'*20}")

    for dev in results:
        hostname = dev["hostname"] or "—"
        mac = dev["mac"] or "—"
        print(f"  {dev['ip']:<18} {mac:<20} {hostname:<25} {dev['vendor']}")

    print()


if __name__ == "__main__":
    main()
