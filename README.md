# Linux EDR (Single Node)

A single-node endpoint detection and response (EDR) style monitoring project for Ubuntu Linux.  
This project demonstrates how authentication events and process execution telemetry can be
correlated to detect suspicious activity on a Linux system.

### Key Features
- Authentication log monitoring (`/var/log/auth.log`)
- `auditd`-based process execution telemetry
- Time-windowed detections with configurable thresholds
- Investigation-style command-line output similar to commercial EDR tools

---

## Run

### Requirements
- Ubuntu Linux
- Python 3.10+
- `auditd` and `audispd-plugins`
- sudo privileges

---

### Setup

Clone the repository and install dependencies:

```bash
git clone git@github.com:josegrc1a1228/linux-edr-single-node.git
cd linux-edr-single-node

sudo apt update
sudo apt install -y auditd audispd-plugins

python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

## Usage
Run from the repo root:

```bash
python3 -m edr auth-tail
python3 -m edr auth-scan --lines 500
python3 -m edr audit-recent --minutes 60
python3 -m edr detect --window-minutes 60 --sudo-fail-threshold 3 --ssh-fail-threshold 5
```

Authentication Log Scan

Scan recent authentication events for failed sudo or SSH attempts:

```bash
python3 -m edr auth-scan --lines 500
```

Process Execution Timeline

View recently executed commands collected via auditd:

```bash
sudo .venv/bin/python -m edr audit-recent --minutes 60
```
Detection Engine

Run the full detection logic to correlate authentication failures and execution activity:
```bash
sudo .venv/bin/python -m edr detect \
  --window-minutes 60 \
  --sudo-fail-threshold 3 \
  --ssh-fail-threshold 5
```

## Project Demonstration

### 1. Authentication Failure Detection
![Auth Scan](docs/screenshots/01-auth-scan.png)

This screenshot shows the EDR scanning Linux authentication logs (`/var/log/auth.log`)
to detect failed privilege escalation attempts. The tool identifies repeated `sudo`
authentication failures and highlights the user responsible.

---

### 2. Detection Engine Alert
![Detection Alert](docs/screenshots/02-detect-alert.png)

This screenshot demonstrates the core detection engine. The EDR correlates authentication
failures within a time window and triggers an alert when a configurable threshold is exceeded.
It also summarizes the most frequently executed commands during the same period.

---

### 3. Process Execution Timeline
![Audit Timeline](docs/screenshots/03-audit-recent.png)

This screenshot shows process execution telemetry collected via `auditd`. The EDR displays
a timeline of executed commands, including user context and executable paths, providing
visibility similar to commercial EDR platforms.

