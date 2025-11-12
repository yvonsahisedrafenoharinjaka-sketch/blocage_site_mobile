#!/usr/bin/env python3
"""
Script combiné : 
- Génère automatiquement MOBILE_KEYWORDS à partir de la base IEEE OUI
- Bloque les appareils mobiles via leurs MAC sur le partage Internet
- Applique un firewall avec whitelist pour certains sites
- Crée une tâche planifiée pour démarrage automatique
- Silencieux, sans affichage console
"""

import urllib.request
import re
import subprocess
import socket
import time
import os
import sys

OUI_URL = "http://standards-oui.ieee.org/oui/oui.txt"
OUI_FILE = os.path.join(os.environ.get("TEMP", "."), "oui.txt")

MOBILE_IDENTIFIERS = [
    "Apple", "Samsung", "Huawei", "Xiaomi", "Oppo", "Vivo",
    "OnePlus", "Google", "Motorola", "Nokia", "BlackBerry", "Sony",
    "Realme", "Lenovo", "Asus", "LG", "HTC", "Meizu", "ZTE", "Tecno", "Infinix"
]

WHITELIST = [
    "dcp.assttl.uk",
    "mail.google.com",
    "accounts.google.com",
    "ssl.gstatic.com",
    "www.gstatic.com",
    "lh3.googleusercontent.com",
    "docs.google.com",
    "drive.google.com",
    "spreadsheets.google.com",
    "apis.google.com",
    "fonts.gstatic.com",
    "docs.googleusercontent.com"
]

TASK_NAME = "BlockMobileFirewall"
EXE_PATH = os.path.abspath(sys.argv[0]) 

def download_oui():
    urllib.request.urlretrieve(OUI_URL, OUI_FILE)

def generate_mobile_keywords():
    MOBILE_KEYWORDS = set()
    with open(OUI_FILE, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            match = re.match(r"^([0-9A-Fa-f]{2}-[0-9A-Fa-f]{2}-[0-9A-Fa-f]{2})\s+\(base 16\)\s+(.+)", line)
            if match:
                _, vendor = match.groups()
                vendor_clean = vendor.strip()
                if any(keyword.lower() in vendor_clean.lower() for keyword in MOBILE_IDENTIFIERS):
                    MOBILE_KEYWORDS.add(vendor_clean)
    return list(MOBILE_KEYWORDS)

def extract_prefixes(keywords):
    prefixes = set()
    with open(OUI_FILE, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            match = re.match(r"^([0-9A-Fa-f]{2}-[0-9A-Fa-f]{2}-[0-9A-Fa-f]{2})\s+\(base 16\)\s+(.+)", line)
            if match:
                prefix, vendor = match.groups()
                vendor_clean = vendor.strip()
                if vendor_clean in keywords:
                    prefixes.add(prefix.replace("-", ":").upper())
    return list(prefixes)

def ps(cmd):
    subprocess.run(["powershell", "-Command", cmd], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

def resolve_ips(domain):
    try:
        return {r[4][0] for r in socket.getaddrinfo(domain, None, socket.AF_INET)}
    except:
        return set()

def apply_firewall_rules():
    ps("Set-NetFirewallProfile -Profile Domain,Public,Private -DefaultOutboundAction Block")
    ps("netsh advfirewall firewall add rule name='Allow DNS Out' dir=out action=allow protocol=UDP remoteport=53")
    ps("netsh advfirewall firewall add rule name='Allow DNS TCP' dir=out action=allow protocol=TCP remoteport=53")

    allowed_ips = set()
    for site in WHITELIST:
        allowed_ips |= resolve_ips(site)

    for ip in allowed_ips:
        cmd = f"netsh advfirewall firewall add rule name='Allow {ip}' dir=out action=allow protocol=TCP remoteip={ip} remoteport=80,443"
        ps(cmd)

def block_mobile_macs(prefixes):
    for prefix in prefixes:
        cmd = f"netsh wlan add filter permission=deny ssid=* networktype=infrastructure mac={prefix}"
        ps(cmd)

def create_startup_task():

    result = subprocess.run(["schtasks", "/Query", "/TN", TASK_NAME], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if result.returncode != 0:
        subprocess.run([
            "schtasks", "/create", "/tn", TASK_NAME,
            "/tr", f'"{EXE_PATH}"', "/sc", "onlogon", "/rl", "highest", "/f"
        ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def main():
    download_oui()
    keywords = generate_mobile_keywords()
    prefixes = extract_prefixes(keywords)
    block_mobile_macs(prefixes)
    apply_firewall_rules()
    create_startup_task()
    while True:
        time.sleep(6 * 3600)  
        block_mobile_macs(prefixes)
        apply_firewall_rules()

if __name__ == "__main__":
    main()
