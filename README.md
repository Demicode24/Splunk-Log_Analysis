# Lab 3 — Splunk SIEM & Log Analysis
### Splunk Free · Azure VM · SOC Skills · Security Monitoring

---

| Field | Value |
|---|---|
| **Certification alignment** | CompTIA Security+ · CySA+ · Splunk Core Certified User |
| **Free tools** | Splunk Enterprise — 60-day trial, then permanently free at 500 MB/day |
| **Time to complete** | 4–6 hours across multiple sessions |
| **Estimated cost** | $0 — Splunk Free licence covers everything in this lab |
| **Career relevance** | SOC Analyst (Tier 1–3) · Security Engineer · Incident Responder |

---

## Overview

A medium-sized organisation generates millions of log events every day — Windows Event Logs, authentication logs from Active Directory, firewall logs, web server access logs, cloud resource logs. Without a SIEM, those logs sit in separate systems and nobody can search across them, correlate events, or identify patterns that indicate an attack.

The SIEM is the SOC's primary tool. When an alert fires, the analyst opens the SIEM and searches the logs to understand what happened, when, from where, and what was affected. Splunk is the most widely deployed commercial SIEM — learning it in a free lab gives you a concrete, demonstrable skill that appears on job descriptions for almost every security operations role.

| Role | How this lab applies |
|---|---|
| SOC Analyst Tier 1 | Monitoring dashboards, searching logs for suspicious activity, escalating findings |
| SOC Analyst Tier 2–3 | Building detection rules, correlating events across data sources, threat hunting |
| Cloud Security Engineer | Microsoft Sentinel and AWS Security Hub use the same SIEM concepts — this lab teaches the mental model |
| Incident Responder | Searching logs during an active incident, building a timeline, identifying scope of compromise |

---

## Architecture — How Splunk Receives and Processes Logs

```
┌─────────────────────────────────────────────────────────────────────┐
│                          Azure VNet                                 │
│                                                                     │
│   ┌──────────────────────────────────┐                              │
│   │  Windows Server VM (Lab 1)       │                              │
│   │  Domain Controller — lab.local   │                              │
│   │                                  │                              │
│   │  ┌────────────────────────────┐  │                              │
│   │  │  Splunk Universal          │  │                              │
│   │  │  Forwarder                 │  │                              │
│   │  │                            │  │                              │
│   │  │  inputs.conf monitors:     │  │                              │
│   │  │  • WinEventLog://Security  │  │                              │
│   │  │  • WinEventLog://System    │  │                              │
│   │  │  • WinEventLog://Application│ │                              │
│   │  └────────────┬───────────────┘  │                              │
│   └───────────────┼──────────────────┘                              │
│                   │                                                 │
│        Port 9997 (encrypted, VNet only)                             │
│                   │                                                 │
│   ┌───────────────▼──────────────────────────────────────────────┐  │
│   │  Ubuntu 22.04 VM — Splunk Enterprise                         │  │
│   │                                                              │  │
│   │   ┌─────────────┐   ┌──────────────┐   ┌─────────────────┐  │  │
│   │   │   Indexer   │   │    Search    │   │    Alerting     │  │  │
│   │   │             │   │   & SPL      │   │    Engine       │  │  │
│   │   │ index=      │   │              │   │                 │  │  │
│   │   │ windows_logs│──▶│ EventCode=   │──▶│ Brute force     │  │  │
│   │   │             │   │ 4624 / 4625  │   │ alert fires     │  │  │
│   │   │             │   │ / 4740       │   │ every 15 min    │  │  │
│   │   └─────────────┘   └──────────────┘   └─────────────────┘  │  │
│   │                                                              │  │
│   │   ┌──────────────────────────────────────────────────────┐   │  │
│   │   │  Dashboard — Windows Security Overview               │   │  │
│   │   │  • Failed logins (4625)  • Account lockouts (4740)   │   │  │
│   │   │  • Login activity over time  • Top source IPs        │   │  │
│   │   └──────────────────────────────────────────────────────┘   │  │
│   │                                                              │  │
│   │   Web UI: http://<vm-ip>:8000    (port 8000, your IP only)  │  │
│   └──────────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────────┘
```

> **Data flow:** Windows Security events are generated on the AD VM → the Universal Forwarder monitors them via `inputs.conf` → events are compressed, encrypted, and forwarded over port 9997 → Splunk indexes them into `windows_logs` → SPL searches and dashboards make them searchable in the web UI.

---

## Key Concepts — Read Before Starting

### What is a SIEM?

SIEM stands for Security Information and Event Management. A SIEM collects log data from across your entire environment — servers, workstations, firewalls, cloud services, applications — and makes it all searchable in one place. Two core jobs:

1. **Correlation** — connect events across different systems to identify patterns no single system would reveal alone
2. **Alerting** — automatically notify analysts when suspicious conditions are met

Without a SIEM, a security team logs into each system individually and searches its logs manually. With a SIEM, one analyst can search across thousands of systems simultaneously.

### What is SPL — Splunk Processing Language?

SPL is the query language used to search Splunk. It works as a pipeline — you start with a search, then pipe the results through commands that filter, transform, and visualise the data.

```spl
index=windows_logs EventCode=4625
| stats count by Account_Name
| sort -count
```

This finds all failed login events, counts them by username, and sorts highest to lowest. Every SPL search follows the same pattern: **find the events → shape the results**.

### What is a Splunk index?

An index in Splunk is like a database table — a named storage bucket where events are kept. When logs arrive, they are stored in an index. When you search, you specify which index with `index=name`. In this lab you create one index called `windows_logs`.

### What is the Universal Forwarder?

A lightweight free agent you install on any machine whose logs you want to send to Splunk. It monitors log files and Windows Event Logs, compresses and encrypts the data, and forwards it over port 9997. Designed to run invisibly in the background on production servers with minimal CPU and RAM usage.

### Windows Event IDs — the three you will use constantly

| Event ID | Meaning | What it indicates |
|---|---|---|
| **4624** | Successful logon | A user authenticated successfully |
| **4625** | Failed logon | A logon attempt was rejected — wrong password, unknown account |
| **4740** | Account locked out | Too many failed attempts triggered the lockout policy |

> **Pattern recognition:** A spike in 4625 events for one account = likely brute force. Hundreds of 4625 events spread across many accounts = password spray attack. Both patterns trigger the alert you build in Step 5.

### What is inputs.conf?

A configuration file that tells the Universal Forwarder what data to collect. It lives on the machine where the forwarder is installed. Each section, marked with square brackets, defines one data source. Edit once — the forwarder reads it automatically on restart.

---

## What You Will Learn

| Skill | Real-world application |
|---|---|
| Deploy Splunk and configure a data input | Getting data in is step one of every Splunk deployment |
| Navigate the Splunk interface | Search, dashboards, alerts, reports — table stakes for any SOC role |
| Write SPL searches | The skill that separates analysts who find threats from analysts who stare at dashboards |
| Build security dashboards | Visualise login failures, top source IPs, and authentication activity at a glance |
| Identify failed login attempts | Distinguish normal user error from a brute force attack |
| Build an automated alert | Splunk fires when conditions you define are met — this is how real SOC detection works |
| Search for account lockout events | A trail of lockout events can indicate a password spray attack in progress |

---

## Prerequisites

- Lab 1 (Active Directory) completed — the Windows Server VM is the log source for this lab
- An Azure free account for the Ubuntu Splunk VM
- Basic familiarity with SSH (setup instructions included below)

> **No Lab 1 VM yet?** Splunk ships with built-in sample data. You can complete most search exercises using the sample indexes while you build out Lab 1.

---

## Step 1 — Get Splunk Free

Splunk Enterprise is free to download. You get a 60-day full trial, after which it converts automatically to the free licence (500 MB/day — more than enough for a home lab).

You want **Splunk Enterprise** — not Splunk Cloud (hosted SaaS) and not Splunk SOAR.

Go to: [splunk.com/en_us/download/splunk-enterprise.html](https://www.splunk.com/en_us/download/splunk-enterprise.html)

### Use a temporary email address for registration

Splunk requires a registration form before download. You do not need to use personal details.

1. Go to [temp-mail.org](https://temp-mail.org/en/) — a temporary address is generated automatically. Copy it.
2. Paste it into the Splunk registration Email field. Fill remaining fields with dummy information (any name, company, job title, phone number — none are verified).
3. Splunk sends a confirmation email. Return to temp-mail.org — it appears within a minute. Click the confirmation link. You can now access the download.

---

## Step 2 — Deploy the Splunk VM on Azure

Running Splunk on an Azure VM means it stays running when your laptop is closed, you can access it from anywhere, and logs flow directly from your Lab 1 AD VM over the internal Azure network.

| VM Setting | Value |
|---|---|
| OS | Ubuntu 22.04 LTS (free tier eligible) |
| Size | Standard_B2s (2 vCPU, 4 GB RAM — Splunk requires at least 4 GB) |
| Disk | 30 GB minimum |
| Inbound NSG ports | 8000 (Splunk web UI) · 9997 (forwarder input) · 22 (SSH) |

> ⚠️ **Security:** Open port 8000 and port 22 to your IP address only. Open port 9997 to the VNet address range only (e.g. `10.0.0.0/16`) — not the public internet.

### How to SSH into your Linux VM

**macOS / Linux** — SSH is built in. Open Terminal and run:

```bash
ssh yourusername@YOUR_VM_PUBLIC_IP
# Replace yourusername with the admin username you set in Azure
# Type yes when prompted about the host fingerprint
```

**Windows** — install [PuTTY](https://www.putty.org) first (free SSH client):

1. Go to putty.org → download the 64-bit Windows installer → install with defaults
2. Open PuTTY → enter your VM's public IP in **Host Name** → Port `22` → Connection type **SSH** → click **Open**
3. Accept the host key on first connection → enter your VM username and password

> When typing your password in PuTTY, nothing appears on screen — no dots, no asterisks. This is normal Linux behaviour. Type your password and press Enter.

### Install Splunk on the Ubuntu VM

```bash
# Download Splunk Enterprise (version 10.2.2 — current as of April 2026)
wget -O splunk-10.2.2-linux-amd64.deb \
  "https://download.splunk.com/products/splunk/releases/10.2.2/linux/splunk-10.2.2-80b90d638de6-linux-amd64.deb"

# NOTE: Splunk updates this URL with every new release.
# If wget returns a 404, log into splunk.com → Free Trials and Downloads
# → select Linux .deb → copy the wget command shown on the download page.

# Install the package
sudo dpkg -i splunk-10.2.2-linux-amd64.deb

# Start Splunk and accept the licence — you will be prompted to set admin credentials
sudo /opt/splunk/bin/splunk start --accept-license

# Enable Splunk to start automatically on VM reboot
sudo /opt/splunk/bin/splunk enable boot-start

# Access the web UI:
# http://<YOUR_VM_PUBLIC_IP>:8000
```

---

## Step 3 — Configure Data Inputs

### Part A — Enable receiving in Splunk

Before installing the forwarder, tell Splunk to listen for incoming data.

1. Log into the Splunk web UI at `http://your-vm-ip:8000`
2. Click **Settings** → **Forwarding and Receiving**
3. Click **Configure Receiving** → **New Receiving Port** → enter `9997` → **Save**
4. Click **Settings** → **Indexes** → **Create New Index** → name it `windows_logs` → **Save**

### Part B — Install the Universal Forwarder on Windows Server

> Do this on your **Windows Server VM from Lab 1** — not on the Splunk Ubuntu VM.

1. On your Windows Server VM, go to [splunk.com/en_us/download/universal-forwarder.html](https://www.splunk.com/en_us/download/universal-forwarder.html)
2. Download the Windows 64-bit installer
3. Run the installer:
   - **Deployment Server:** your Splunk VM's private IP and port `8089`
   - **Receiving Indexer:** your Splunk VM's private IP and port `9997`
4. Complete the installation with default settings

### Part C — Configure inputs.conf

The `inputs.conf` file tells the forwarder which Windows Event Logs to collect. Create or edit this file on your Windows Server VM.

> **File path — must be exact:**
> `C:\Program Files\SplunkUniversalForwarder\etc\system\local\inputs.conf`
>
> If the `local` folder does not exist, create it. Open Notepad as Administrator and save the file to that exact location.

```ini
# inputs.conf — Windows Server VM
# Each section in square brackets defines one log source

[WinEventLog://Security]
# Security log: all authentication events — logins, failures, lockouts
disabled = 0
# disabled=0 = enabled | disabled=1 = off
start_from = oldest
# Collect historical events, not just new ones going forward
current_only = 0
evt_resolve_ad_obj = 1
# Resolve AD object names so usernames appear instead of SIDs

[WinEventLog://System]
# System log: OS-level events — service starts/stops, driver failures
disabled = 0

[WinEventLog://Application]
# Application log: events from installed applications
disabled = 0
```

```powershell
# After saving inputs.conf, restart the forwarder to apply changes
# Run in PowerShell as Administrator on the Windows Server VM:
Restart-Service SplunkForwarder
```

---

## Step 4 — Essential SPL Searches

All searches are typed into the search bar in the **Search & Reporting** app. Select a time range using the time picker on the right side of the search bar.

### Confirm data is flowing

```spl
index=windows_logs | head 100
```
> Returns the first 100 events. If this returns results, your forwarder is working. If empty, confirm the `SplunkForwarder` service is running on the Windows VM.

---

### Find failed login attempts (EventCode 4625)

```spl
index=windows_logs sourcetype=WinEventLog:Security EventCode=4625
| stats count by Account_Name, Workstation_Name
| sort -count

# EventCode=4625        — failed logon events only
# stats count by ...    — count events grouped by username and source machine
# sort -count           — highest count first (minus = descending)
# 5+ failures for one account in a short window = possible brute force
```

---

### Find successful logins (EventCode 4624)

```spl
index=windows_logs sourcetype=WinEventLog:Security EventCode=4624
| stats count by Account_Name, Logon_Type
| sort -count

# Logon_Type 2  = interactive (keyboard login)
# Logon_Type 3  = network (file share / network resource)
# Logon_Type 10 = remote interactive (RDP session)
# Logon_Type 5  = service account (automated, usually expected)
```

---

### Find account lockout events (EventCode 4740)

```spl
index=windows_logs sourcetype=WinEventLog:Security EventCode=4740
| table _time, Account_Name, Caller_Computer_Name
| sort -_time

# EventCode=4740         — account lockout events only
# Caller_Computer_Name   — machine where failed attempts originated
# Multiple lockouts for the same account = likely brute force or password spray
```

---

### Top 10 failed login usernames — threat hunting

```spl
index=windows_logs sourcetype=WinEventLog:Security EventCode=4625 earliest=-24h
| stats count as failures by Account_Name
| sort -failures
| head 10

# earliest=-24h      — last 24 hours only
# count as failures  — rename column for readability
# head 10            — top 10 results only
# 20+ failures in 24h warrants investigation
# Usernames that don't exist in AD = account enumeration attack
```

---

### Detect after-hours logins

```spl
index=windows_logs sourcetype=WinEventLog:Security EventCode=4624
| eval hour=strftime(_time, "%H")
| where hour < 7 OR hour > 19
| table _time, Account_Name, Workstation_Name, Logon_Type
| sort -_time

# eval hour=strftime(...)    — extract just the hour from the timestamp
# where hour < 7 OR > 19    — keep only events outside 7am–7pm
# Logon_Type 5 after hours  = service account, usually expected
# Logon_Type 2 or 10 after hours = interactive login, warrants review
```

---

## Step 5 — Build a Security Dashboard

1. In Splunk, click **Dashboards** in the top navigation
2. Click **Create New Dashboard** → name it `Windows Security Overview` → click **Create**
3. Click **Add Panel** for each panel below — select **New Search**, paste the search, choose the visualisation, and save

| Panel | Search | Visualisation |
|---|---|---|
| Failed Logins — Last 24h | `EventCode=4625` with `stats count by Account_Name` | Bar chart |
| Account Lockouts — Last 7d | `EventCode=4740` with `table` output | Events list |
| Login Activity Over Time | `EventCode=4624` with `timechart count` | Line chart |
| Top Source IPs — After Hours | After-hours search with `stats count by Workstation_Name` | Column chart |

---

## Step 6 — Create an Automated Alert

Run this search first to confirm it works:

```spl
index=windows_logs sourcetype=WinEventLog:Security EventCode=4625
| stats count as failures by Account_Name
| where failures > 10
# Any account with more than 10 failed logins
# In a real environment, 10 failures in 15 minutes is a strong brute force indicator
```

Then save it as an alert:

1. Click **Save As → Alert**
2. **Name:** `Potential Brute Force — High Failure Count`
3. **Alert type:** Scheduled
4. **Run every:** 15 minutes
5. **Trigger condition:** Number of Results is greater than 0
6. **Trigger actions:** Add to Triggered Alerts
7. Click **Save**

> **Tuning matters:** An alert that fires too broadly creates alert fatigue — analysts stop paying attention. An alert that is too narrow misses real threats. The threshold of 10 failures is a starting point. In a real environment you tune it based on false positives observed over time.

---

## Verification

| Check | How to verify |
|---|---|
| Data is flowing into Splunk | Run `index=windows_logs \| head 10` — should return recent events |
| Failed login search works | Run the EventCode=4625 search — if empty, intentionally type a wrong password on the Windows VM a few times, then search again |
| Dashboard displays data | Windows Security Overview dashboard shows populated panels with charts |
| Alert is active | **Settings → Searches, Reports, and Alerts** — your alert appears as Enabled |

---

## Troubleshooting

| Problem | Fix |
|---|---|
| `index=windows_logs` returns no results | Confirm the `SplunkForwarder` service is running on the Windows VM: `Get-Service SplunkForwarder` in PowerShell |
| Forwarder installed but no data appearing | Check that port 9997 is open in the Azure NSG for the Splunk VM, and that the receiving port was configured in Splunk Settings |
| `inputs.conf` changes not taking effect | Restart the forwarder: `Restart-Service SplunkForwarder` on the Windows VM |
| Splunk web UI not loading | Confirm port 8000 is open in the NSG and that Splunk is running: `sudo /opt/splunk/bin/splunk status` on the Ubuntu VM |
| wget returns 404 for Splunk download | The URL changes with each release. Log into splunk.com → Free Trials and Downloads → copy the current wget command from the download page |
| Dashboard panels show no data | Check the time range picker — widen it to **Last 7 days** or **All time** to confirm data exists before narrowing |
| SPL search returns a parse error | SPL is case-sensitive for field names. Check `Account_Name`, `EventCode`, and `Workstation_Name` are capitalised exactly as shown |

---

## Portfolio Note

Export your SPL searches and save them as `.txt` files alongside your captures from Lab 2. For each search, note what you were looking for, what the results showed, and what your conclusion was. When an interviewer asks how you would investigate a brute force attempt — walk them through this lab step by step.

---

*Lab series: Security Operations · Previous: [Lab 2 — Wireshark](../lab-02-wireshark/README.md) · Next up: Lab 4*
