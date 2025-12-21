# Linux EDR (Single Node)

Single-node endpoint monitoring project for Ubuntu:
- Auth log monitoring (/var/log/auth.log)
- auditd-based process execution telemetry
- Simple detections + investigation workflow

## Run
(coming soon)

## Usage
Run from the repo root:

```bash
python3 -m edr auth-tail
python3 -m edr auth-scan --lines 500
python3 -m edr audit-recent --minutes 60
python3 -m edr detect --window-minutes 60 --sudo-fail-threshold 3 --ssh-fail-threshold 5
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

