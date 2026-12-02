#!/usr/bin/env python3
"""
Saved vendor prefixes for the MAC Vendor Scanner.

A saved "vendor" is a friendly name mapped to a MAC prefix (4-6 hex
characters, the first 2-3 octets of a MAC address). Entries live in a
JSON file so the CLI and GUI share the same list.
"""

import json
import os
import re

CONFIG_DIR = os.path.join(os.path.expanduser("~"), ".config", "mac-scanner")
VENDOR_FILE = os.path.join(CONFIG_DIR, "vendors.json")


def normalize_mac_prefix(raw):
    """Normalize a vendor MAC prefix to '0C:38:3E' form. None if invalid."""
    clean = re.sub(r"[^0-9a-fA-F]", "", str(raw or ""))
    if len(clean) < 4 or len(clean) > 6 or len(clean) % 2 != 0:
        return None
    pairs = [clean[i:i + 2].upper() for i in range(0, len(clean), 2)]
    return ":".join(pairs)


def load_vendors():
    """Return saved vendors as {name: prefix}. Tolerates a missing or corrupt file."""
    try:
        with open(VENDOR_FILE, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    vendors = {}
    for name, prefix in data.items():
        norm = normalize_mac_prefix(prefix)
        if norm:
            vendors[str(name)] = norm
    return vendors


def save_vendors(vendors):
    """Write {name: prefix} to disk, sorted by name (case-insensitive)."""
    os.makedirs(CONFIG_DIR, exist_ok=True)
    ordered = {name: vendors[name] for name in sorted(vendors, key=str.lower)}
    with open(VENDOR_FILE, "w", encoding="utf-8") as fh:
        json.dump(ordered, fh, indent=2)
        fh.write("\n")


def add_vendor(name, prefix):
    """
    Save a named vendor prefix.

    Returns (clean_name, normalized_prefix, error). On success error is
    None; on failure both values are None and error explains why.
    """
    clean_name = re.sub(r"\s+", " ", (name or "").strip())
    if not clean_name:
        return None, None, "Enter a vendor name."
    if len(clean_name) > 40:
        return None, None, "Vendor name is too long (40 characters max)."

    norm = normalize_mac_prefix(prefix)
    if not norm:
        return None, None, "Prefix must be 4-6 hex characters (the first 2-3 octets)."

    vendors = load_vendors()
    for existing, existing_prefix in vendors.items():
        if existing.lower() == clean_name.lower():
            return None, None, f"'{existing}' is already saved as {existing_prefix}."

    vendors[clean_name] = norm
    save_vendors(vendors)
    return clean_name, norm, None


def remove_vendor(name):
    """Delete a saved vendor by name (case-insensitive). True if removed."""
    vendors = load_vendors()
    target = next(
        (n for n in vendors if n.lower() == (name or "").strip().lower()), None
    )
    if target is None:
        return False
    del vendors[target]
    save_vendors(vendors)
    return True


def resolve_prefix(text):
    """
    Resolve user input to a MAC prefix.

    A saved vendor name (case-insensitive) wins; otherwise the input is
    treated as a raw prefix. Returns None if it cannot resolve.
    """
    raw = (text or "").strip()
    if not raw:
        return None
    for name, prefix in load_vendors().items():
        if name.lower() == raw.lower():
            return prefix
    return normalize_mac_prefix(raw)
