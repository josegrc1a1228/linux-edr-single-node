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

### Screenshot 1 – Authentication Log Analysis
This screenshot shows the `auth-scan` module parsing `/var/log/auth.log` to detect failed authentication attempts.  
The tool correctly identifies failed sudo attempts and attributes them to the appropriate user, demonstrating real-time credential abuse detection.

![Auth Scan](screenshots/screenshot-auth-scan.png)

---

### Screenshot 2 – Detection Engine Output
This screenshot shows the detection engine running with defined thresholds.  
The system analyzes recent authentication activity and reports whether alert thresholds are exceeded, simulating a real EDR detection rule.

![Detection Engine](screenshots/screenshot-detect.png)

---

### Screenshot 3 – Auditd Process Monitoring
This screenshot demonstrates integration with Linux `auditd`.  
Executed commands are captured using `execve` audit rules and displayed in a structured table, including UID, AUID, executable path, and command line.

![Audit Events](screenshots/screenshot-audit-recent.png)
