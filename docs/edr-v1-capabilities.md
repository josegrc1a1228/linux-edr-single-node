# EDR v1 Capabilities Overview

## Purpose
This document describes the current capabilities of the EDR agent (v1) prior
to SIEM integration. The goal is to establish a stable baseline of functionality
and telemetry before extending the system with centralized logging, detection
rules, and dashboards.

---

## Environment
- Platform: Linux (Ubuntu)
- Deployment: Single-node endpoint
- Version: EDR v1 (baseline)

---

## Event Types Collected

### Process Monitoring
- Detects process creation events
- Captures parent-child process relationships
- Records command-line execution details

### Network Monitoring
- Detects outbound network connections
- Captures destination IP address and port
- Associates network activity with originating process

### Persistence Monitoring
- Detects persistence mechanisms such as:
  - Cron job creation or modification
  - Startup scripts or services
- Logs changes indicative of long-term system persistence

---

## Data Fields Captured

Common fields across events:
- Timestamp
- Hostname
- Event type (process, network, persistence)
- Severity level (if applicable)

Process-specific fields:
- Process name
- Process ID (PID)
- Parent process ID (PPID)
- Command line
- Executing user

Network-specific fields:
- Destination IP address
- Destination port
- Associated process name / PID

Persistence-specific fields:
- Persistence mechanism type
- File path or configuration modified
- Associated process or user (if available)

---

## Logging Details
- Logs are written locally on the endpoint
- Format: Plain text / partially structured output
- One or more events may span multiple lines
- Logs are not yet normalized for SIEM ingestion

---

## Detection Logic
- Rule-based detection logic is implemented locally within the EDR
- Detection focuses on suspicious behavior patterns rather than signatures
- Alerts are generated at the endpoint level only (no central correlation)

---

## Identified Gaps for SIEM Integration
- Logs are not fully structured as single-line JSON events
- Field names are not standardized across event types
- No centralized log forwarding mechanism
- No correlation or alerting across multiple events or hosts

---

## Next Steps
- Normalize EDR logs into structured JSON format
- Introduce centralized log ingestion into a SIEM
- Build detection rules and dashboards based on EDR telemetry
- Use SIEM outputs as inputs for GRC and risk assessment activities
