# 📊 SOC Threat Intelligence Dashboard

> A live, auto-refreshing terminal dashboard that aggregates threat alerts, CVE feeds, and blocked IP lists — simulating a real Security Operations Centre (SOC) monitoring environment.

---

## 📌 About The Project

A SOC analyst's most important tool is their dashboard — a single pane of glass showing everything happening across the network in real time.

This project simulates that environment in a Python terminal, displaying:
- Live threat alerts with severity levels
- Latest CVE vulnerability feed
- Blocked/mitigated IP list
- Threat statistics and breakdown by type

The dashboard **auto-refreshes every 30 seconds** — just like a real SOC screen.

---

## 🛠️ Tech Stack

| Tool | Purpose |
|------|---------|
| Python 3 | Core language |
| `json` | Threat data storage and logging |
| `datetime` | Live timestamps |
| `time` | Auto-refresh loop |
| `collections` | Statistics aggregation |

---

## ✨ Features

- ✅ Live SOC-style terminal dashboard
- ✅ Auto-refreshes every 30 seconds
- ✅ Threat alerts with CRITICAL / HIGH / MEDIUM severity
- ✅ CVE vulnerability feed panel
- ✅ Blocked & mitigated IP panel
- ✅ Threat statistics (by type and severity)
- ✅ Colour-coded alerts (Red / Yellow / Cyan / Green)
- ✅ JSON threat log export
- ✅ VirusTotal API ready (optional)

---

## 🚀 Getting Started

### Prerequisites
```bash
Python 3.x
```

### Installation
```bash
# Clone the repository
git clone https://github.com/Slen01/threat-intel-dashboard.git

# Navigate to project
cd threat-intel-dashboard
```

### Run
```bash
python threat_dashboard.py
```

Press `Ctrl + C` to exit the dashboard.

---

## 📸 Sample Output

```
╔════════════════════════════════════════════════════════╗
║          SOC THREAT INTELLIGENCE DASHBOARD            ║
║              Real-Time Security Operations            ║
╠════════════════════════════════════════════════════════╣
║  ● LIVE   Last Updated: 2025-01-10 10:15:00           ║
╚════════════════════════════════════════════════════════╝

┌─ THREAT STATISTICS ──────────────────────────────────┐
  Total Alerts: 8  |  Active: 3  |  Investigating: 2  |  Blocked: 1

  By Severity:
    CRITICAL   ████ 3
    HIGH       ███ 3
    MEDIUM     █ 1

┌─ ACTIVE THREATS ─────────────────────────────────────┐
  [CRITICAL] TH-001 — Malware
    Source IP   : 203.0.113.50 (CN)
    Target      : Web Server
    Description : Ransomware payload detected in email
    Status      : 🔴 ACTIVE
```

---

## 📊 Severity Levels

| Level | Colour | Meaning |
|-------|--------|---------|
| CRITICAL | 🔴 Red | Immediate action required |
| HIGH | 🟡 Yellow | Investigate within 1 hour |
| MEDIUM | 🔵 Cyan | Monitor and log |
| LOW | 🟢 Green | Informational |

---

## ⚙️ Configuration

```python
REFRESH_INTERVAL = 30     # Dashboard refresh in seconds (default: 30)
LOG_FILE = "threat_log.json"  # Output log file
```

### Optional: VirusTotal API
Add your free VirusTotal API key for real threat data:
```python
VIRUSTOTAL_API_KEY = "your_api_key_here"
```
Get a free key at: [virustotal.com/gui/join-us](https://www.virustotal.com/gui/join-us)

---

## 📁 Project Structure

```
threat-intel-dashboard/
├── threat_dashboard.py     # Main dashboard script
├── threat_log.json         # Auto-generated threat log
└── README.md
```

---

## 🔗 Real-World Application

This simulates dashboards used in:
- **SIEM tools** — Splunk, IBM QRadar, Microsoft Sentinel
- **SOC platforms** — Palo Alto Cortex XSOAR
- **Threat intelligence** — AlienVault OTX, MISP
- **MDR services** — CrowdStrike Falcon, SentinelOne

---

## 🎯 Use Cases

- SOC analyst workflow simulation
- Security monitoring training
- Threat intelligence aggregation
- Incident response dashboard prototype

---

## 🗺️ Future Improvements

- [ ] Web-based dashboard using Flask
- [ ] Real VirusTotal API integration
- [ ] Live log file monitoring
- [ ] Email/SMS alerting for CRITICAL threats
- [ ] Export to PDF report

---

## 👩‍💻 Author

**Madhura Meenatchi**
- GitHub: [@Slen01](https://github.com/Slen01)
- LinkedIn: [Madhura Meenatchi](https://www.linkedin.com/in/madhura-meenatchi-anbu-326865281)
- CEH | CHFI | Cybersecurity Engineer

---

## 📜 License

MIT License — Free to use and modify with attribution.

---

> ⭐ Star this repo if you found it useful for SOC training!
