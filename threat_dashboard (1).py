"""
==================================================
  THREAT INTELLIGENCE DASHBOARD
  Author: Your Name
  Description: Aggregates threat intelligence
               from multiple sources and displays
               a live SOC-style terminal dashboard
==================================================

REQUIREMENTS:
  pip install requests

HOW TO USE:
  1. Run: python threat_dashboard.py
  2. Dashboard auto-refreshes every 30 seconds
  3. Press Ctrl+C to exit

OPTIONAL:
  Get a free VirusTotal API key from:
  https://www.virustotal.com/gui/join-us
"""

import json
import os
import time
import urllib.request
import urllib.error
from datetime import datetime
from collections import defaultdict

# ─── CONFIGURATION ────────────────────────────────
VIRUSTOTAL_API_KEY = ""         # Add your free VT API key here
REFRESH_INTERVAL   = 30        # Dashboard refresh in seconds
LOG_FILE           = "threat_log.json"

# ─── COLOURS ──────────────────────────────────────
RED    = "\033[91m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
MAGENTA= "\033[95m"
RESET  = "\033[0m"
BOLD   = "\033[1m"
CLEAR  = "\033[2J\033[H"


# ─── SIMULATED LIVE THREAT FEED ───────────────────
SIMULATED_THREATS = [
    {
        "id"         : "TH-001",
        "type"       : "Malware",
        "severity"   : "CRITICAL",
        "source_ip"  : "203.0.113.50",
        "target"     : "Web Server",
        "description": "Ransomware payload detected in email attachment",
        "timestamp"  : "2025-01-10 10:01:00",
        "status"     : "ACTIVE",
        "country"    : "CN"
    },
    {
        "id"         : "TH-002",
        "type"       : "Brute Force",
        "severity"   : "HIGH",
        "source_ip"  : "192.168.1.100",
        "target"     : "SSH Service",
        "description": "500+ failed login attempts detected in 5 minutes",
        "timestamp"  : "2025-01-10 10:03:00",
        "status"     : "ACTIVE",
        "country"    : "RU"
    },
    {
        "id"         : "TH-003",
        "type"       : "Phishing",
        "severity"   : "HIGH",
        "source_ip"  : "198.51.100.20",
        "target"     : "Email Gateway",
        "description": "Mass phishing campaign targeting company credentials",
        "timestamp"  : "2025-01-10 10:05:00",
        "status"     : "INVESTIGATING",
        "country"    : "NG"
    },
    {
        "id"         : "TH-004",
        "type"       : "Port Scan",
        "severity"   : "MEDIUM",
        "source_ip"  : "172.16.0.99",
        "target"     : "Network Perimeter",
        "description": "Systematic port scanning of entire subnet",
        "timestamp"  : "2025-01-10 10:07:00",
        "status"     : "MONITORING",
        "country"    : "IR"
    },
    {
        "id"         : "TH-005",
        "type"       : "DDoS",
        "severity"   : "CRITICAL",
        "source_ip"  : "Multiple",
        "target"     : "DNS Server",
        "description": "Volumetric DDoS attack — 50Gbps traffic spike",
        "timestamp"  : "2025-01-10 10:09:00",
        "status"     : "MITIGATING",
        "country"    : "Various"
    },
    {
        "id"         : "TH-006",
        "type"       : "SQLi Attempt",
        "severity"   : "HIGH",
        "source_ip"  : "45.33.32.156",
        "target"     : "Web Application",
        "description": "SQL injection attempt on login endpoint",
        "timestamp"  : "2025-01-10 10:11:00",
        "status"     : "BLOCKED",
        "country"    : "US"
    },
    {
        "id"         : "TH-007",
        "type"       : "Insider Threat",
        "severity"   : "HIGH",
        "source_ip"  : "10.0.0.15",
        "target"     : "File Server",
        "description": "Unusual bulk data download by employee account",
        "timestamp"  : "2025-01-10 10:13:00",
        "status"     : "INVESTIGATING",
        "country"    : "LOCAL"
    },
    {
        "id"         : "TH-008",
        "type"       : "C2 Communication",
        "severity"   : "CRITICAL",
        "source_ip"  : "10.0.0.22",
        "target"     : "Internal Host",
        "description": "Internal host beaconing to known C2 server",
        "timestamp"  : "2025-01-10 10:15:00",
        "status"     : "ACTIVE",
        "country"    : "LOCAL"
    },
]

# ─── RECENT CVEs (Simulated) ──────────────────────
RECENT_CVES = [
    {"id": "CVE-2025-1234", "severity": "CRITICAL", "score": 9.8, "desc": "RCE in OpenSSL 3.x"},
    {"id": "CVE-2025-5678", "severity": "HIGH",     "score": 8.1, "desc": "Privilege escalation in Linux kernel"},
    {"id": "CVE-2025-9012", "severity": "HIGH",     "score": 7.5, "desc": "Auth bypass in Apache HTTP Server"},
    {"id": "CVE-2025-3456", "severity": "MEDIUM",   "score": 6.3, "desc": "XSS in popular CMS platform"},
    {"id": "CVE-2025-7890", "severity": "CRITICAL", "score": 9.1, "desc": "Zero-day in Windows SMB protocol"},
]


def get_severity_colour(severity):
    """Return colour based on severity."""
    colours = {
        "CRITICAL"    : RED,
        "HIGH"        : YELLOW,
        "MEDIUM"      : CYAN,
        "LOW"         : GREEN,
        "INVESTIGATING": MAGENTA,
    }
    return colours.get(severity, RESET)


def get_status_colour(status):
    """Return colour based on alert status."""
    colours = {
        "ACTIVE"      : RED,
        "INVESTIGATING": YELLOW,
        "MONITORING"  : CYAN,
        "MITIGATING"  : MAGENTA,
        "BLOCKED"     : GREEN,
        "RESOLVED"    : GREEN,
    }
    return colours.get(status, RESET)


def calculate_statistics(threats):
    """Calculate threat statistics."""
    stats = defaultdict(int)
    severity_counts = defaultdict(int)
    type_counts = defaultdict(int)
    country_counts = defaultdict(int)

    for t in threats:
        severity_counts[t["severity"]] += 1
        type_counts[t["type"]] += 1
        country_counts[t["country"]] += 1
        if t["status"] == "ACTIVE":
            stats["active"] += 1
        elif t["status"] == "BLOCKED":
            stats["blocked"] += 1
        elif t["status"] == "INVESTIGATING":
            stats["investigating"] += 1

    return stats, severity_counts, type_counts, country_counts


def display_header():
    """Display dashboard header."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"{BOLD}{CYAN}")
    print("  ╔════════════════════════════════════════════════════════╗")
    print("  ║          SOC THREAT INTELLIGENCE DASHBOARD            ║")
    print("  ║              Real-Time Security Operations            ║")
    print(f"  ╠════════════════════════════════════════════════════════╣")
    print(f"  ║  {RED}● LIVE{CYAN}   Last Updated: {now}          ║")
    print("  ╚════════════════════════════════════════════════════════╝")
    print(f"{RESET}")


def display_statistics(threats):
    """Display threat statistics panel."""
    stats, severity_counts, type_counts, country_counts = calculate_statistics(threats)

    print(f"{BOLD}{CYAN}┌─ THREAT STATISTICS {'─' * 38}┐{RESET}")
    print(f"  Total Alerts  : {BOLD}{len(threats)}{RESET}  |  "
          f"{RED}Active: {stats['active']}{RESET}  |  "
          f"{YELLOW}Investigating: {stats['investigating']}{RESET}  |  "
          f"{GREEN}Blocked: {stats['blocked']}{RESET}")

    print(f"\n  {BOLD}By Severity:{RESET}")
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        count  = severity_counts.get(sev, 0)
        colour = get_severity_colour(sev)
        bar    = "█" * count
        print(f"    {colour}{sev:<10}{RESET} {bar} {count}")

    print(f"\n  {BOLD}Top Threat Types:{RESET}")
    sorted_types = sorted(type_counts.items(), key=lambda x: x[1], reverse=True)[:5]
    for ttype, count in sorted_types:
        print(f"    • {ttype:<20} : {count}")

    print(f"{CYAN}└{'─' * 58}┘{RESET}\n")


def display_active_threats(threats):
    """Display active threat alerts."""
    print(f"{BOLD}{RED}┌─ ACTIVE THREATS {'─' * 40}┐{RESET}")

    active = [t for t in threats if t["status"] in ["ACTIVE", "INVESTIGATING", "MITIGATING"]]

    if not active:
        print(f"  {GREEN}✓  No active threats detected{RESET}")
    else:
        for t in active:
            sev_colour    = get_severity_colour(t["severity"])
            status_colour = get_status_colour(t["status"])
            print(f"\n  {sev_colour}[{t['severity']}]{RESET} {BOLD}{t['id']}{RESET} — {t['type']}")
            print(f"    Source IP   : {t['source_ip']} ({t['country']})")
            print(f"    Target      : {t['target']}")
            print(f"    Description : {t['description']}")
            print(f"    Status      : {status_colour}{t['status']}{RESET}")
            print(f"    Time        : {t['timestamp']}")

    print(f"\n{RED}└{'─' * 58}┘{RESET}\n")


def display_cve_feed(cves):
    """Display recent CVE feed."""
    print(f"{BOLD}{YELLOW}┌─ LATEST CVEs {'─' * 43}┐{RESET}")
    for cve in cves:
        sev_colour = get_severity_colour(cve["severity"])
        print(f"  {sev_colour}[{cve['score']:.1f}]{RESET} {BOLD}{cve['id']}{RESET} — {cve['desc']}")
    print(f"{YELLOW}└{'─' * 58}┘{RESET}\n")


def display_blocked_ips(threats):
    """Display blocked IPs panel."""
    blocked = [t for t in threats if t["status"] == "BLOCKED"]
    print(f"{BOLD}{GREEN}┌─ BLOCKED / MITIGATED {'─' * 35}┐{RESET}")
    if blocked:
        for t in blocked:
            print(f"  {GREEN}🚫  {t['source_ip']:<20} [{t['type']}] — {t['description'][:40]}...{RESET}")
    else:
        print(f"  No blocked IPs currently.")
    print(f"{GREEN}└{'─' * 58}┘{RESET}\n")


def log_threats(threats):
    """Save threat data to log file."""
    log_data = {
        "timestamp" : datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "total"     : len(threats),
        "threats"   : threats
    }
    with open(LOG_FILE, "w") as f:
        json.dump(log_data, f, indent=2)


def run_dashboard():
    """Run the main dashboard loop."""
    iteration = 0
    while True:
        iteration += 1
        print(CLEAR, end="")  # Clear screen

        display_header()
        display_statistics(SIMULATED_THREATS)
        display_active_threats(SIMULATED_THREATS)
        display_cve_feed(RECENT_CVES)
        display_blocked_ips(SIMULATED_THREATS)

        # Footer
        print(f"{CYAN}{'─' * 60}{RESET}")
        print(f"  Refresh #{iteration} | Next refresh in {REFRESH_INTERVAL}s | Press Ctrl+C to exit")
        print(f"  Log file: {LOG_FILE}")
        print(f"{CYAN}{'─' * 60}{RESET}\n")

        log_threats(SIMULATED_THREATS)
        time.sleep(REFRESH_INTERVAL)


def main():
    print(f"{BOLD}{CYAN}")
    print("  ╔══════════════════════════════════╗")
    print("  ║  THREAT INTELLIGENCE DASHBOARD  ║")
    print("  ║       Starting up...            ║")
    print(f"  ╚══════════════════════════════════╝{RESET}\n")
    print(f"{YELLOW}[*] Initialising threat feeds...{RESET}")
    time.sleep(1)
    print(f"{GREEN}[+] Loaded {len(SIMULATED_THREATS)} threat indicators{RESET}")
    print(f"{GREEN}[+] Loaded {len(RECENT_CVES)} recent CVEs{RESET}")
    time.sleep(1)
    print(f"{CYAN}[*] Launching dashboard...{RESET}\n")
    time.sleep(1)

    try:
        run_dashboard()
    except KeyboardInterrupt:
        print(f"\n\n{YELLOW}[!] Dashboard stopped by user.{RESET}")
        print(f"{GREEN}[+] Threat log saved to: {LOG_FILE}{RESET}\n")


if __name__ == "__main__":
    main()
