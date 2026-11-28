# SocSeeker

A lightweight **offline SOC (Security Operations Center) triage CLI** in pure
Python (standard library only). Point it at log/telemetry files you own, and
it normalizes the events, runs a built-in detection-rule library, groups
firings into incidents, scores severity, maps each incident to
**MITRE ATT&CK** tactics/techniques, and proposes a response action.

**SocSeeker never auto-remediates.** Every proposed action is marked
`PENDING HUMAN APPROVAL` — a human decides and acts.

> **Authorized use only — analyse only logs you own or have permission to analyse.**

## Credit — the original this is inspired by

SocSeeker is inspired by the *concept* of
**[AiSOC](https://github.com/beenuar/AiSOC)** by **beenuar** — an open-source,
self-hostable AI Security Operations Center that ingests security telemetry,
runs detection rules, groups firings into incidents, investigates with an LLM
agent and proposes human-approved responses. AiSOC is MIT licensed (verified
live on 2026-11-28). SocSeeker is **original code written from that concept** —
no code was copied from AiSOC. Where AiSOC is a full platform (LLM agents,
Kafka, Docker, ~2 GB model), SocSeeker is the small offline opposite: a
single-file, rule-based triage tool with **no API keys, no Docker and no model
downloads**.

## Install

Requires Python 3.9+ and nothing else — no dependencies to install.

```bash
git clone https://github.com/CyberBoy50/SocSeeker.git
cd SocSeeker
python3 socseeker.py --version   # SocSeeker 1.0.0
```

## Usage

```bash
# List the 28 built-in detection rules
python3 socseeker.py rules

# Analyse a log file (JSON Lines and/or syslog-style lines)
python3 socseeker.py analyze samples/bruteforce.jsonl
python3 socseeker.py analyze samples/syslog-sample.log

# JSON report instead of the human-readable one
python3 socseeker.py analyze samples/mixed.jsonl --format json

# Only show critical incidents; write the report to a file
python3 socseeker.py analyze samples/mixed.jsonl --min-severity critical -o report.txt

# Read from stdin
cat /var/log/auth.log | python3 socseeker.py analyze -

# Quick demo on the bundled sample logs
python3 socseeker.py demo
```

### Input formats

* **JSON Lines** — one JSON object per line. Field names are flexible:
  `timestamp`/`time`/`ts`, `host`/`hostname`, `user`/`username`/`actor`,
  `src_ip`/`source_ip`, `dst_ip`, `dst_port`, `action`/`event`,
  `outcome`/`result`/`status`, `message`/`msg`, `bytes_out`/`bytes`,
  `location`/`country`, `hash`/`sha256`/`md5`, `process`.
* **Syslog-style** — e.g. `Nov 28 10:00:01 WEB-01 sshd[1234]: Failed password
  for alice from 203.0.113.7 port 51234 ssh2`. Usernames, IPs, login
  success/failure and sudo are extracted automatically.

Lines that match neither format are counted as skipped, never fatal.

### Output

* **Text report** — summary counts, then one block per incident: severity,
  score (0–100), MITRE tactic/technique, entities, first/last seen, evidence
  lines, recommended response and its `PENDING HUMAN APPROVAL` status.
* **JSON report** — the same data as structured JSON (`tool`, `version`,
  `events_total`, `summary_by_severity`, `incidents[]`, …) for piping into
  other tools.

## Examples

```bash
$ python3 socseeker.py analyze samples/bruteforce.jsonl
SocSeeker v1.0.0 — Incident Triage Report
================================================================
Events analysed: 7 (skipped unparsable lines: 0)
Rules evaluated: 28  |  Findings: 2  |  Incidents: 2
Severity: critical=0, high=2, medium=0, low=0

[INC-0001] Successful login after brute force — alice from 203.0.113.7
Severity: HIGH  |  Score: 76/100  |  Rule: SS-007
MITRE ATT&CK: Initial Access (T1078)
Recommended response: Assume the account may be compromised: force a password
reset and revoke sessions after human review.
Response status: PENDING HUMAN APPROVAL — no action taken
```

```bash
$ python3 socseeker.py demo --format json | python3 -c \
    "import json,sys; d=json.load(sys.stdin); print(d['incidents_total'], 'incidents')"
28 incidents
```

## Detection rules (28)

| ID | Rule | MITRE | Severity |
|----|------|-------|----------|
| SS-001 | Brute-force login (≥5 failures / 10 min) | Credential Access (T1110.001) | High |
| SS-002 | Impossible travel | Initial Access (T1078) | High |
| SS-003 | Privilege escalation | Privilege Escalation (T1068) | High |
| SS-004 | Data exfiltration pattern | Exfiltration (T1041) | High |
| SS-005 | Malware hash match | Execution (T1204.002) | Critical |
| SS-006 | Failed logins from a new source | Credential Access (T1110) | Medium |
| SS-007 | Successful login after brute force | Initial Access (T1078) | High |
| SS-008 | New admin account created | Persistence (T1136) | High |
| SS-009 | Security tool disabled | Defense Evasion (T1562.001) | High |
| SS-010 | Suspicious encoded PowerShell | Execution (T1059.001) | High |
| SS-011 | Lateral movement | Lateral Movement (T1021) | High |
| SS-012 | Port scan | Discovery (T1046) | Medium |
| SS-013 | DNS tunneling pattern | Command and Control (T1071.004) | Medium |
| SS-014 | Unusual outbound connection | Command and Control (T1071.001) | Medium |
| SS-015 | Credential dumping tool | Credential Access (T1003.001) | Critical |
| SS-016 | Persistence mechanism created | Persistence (T1053) | Medium |
| SS-017 | Web shell / suspicious web request | Initial Access (T1505.003) | High |
| SS-018 | SQL injection pattern | Initial Access (T1190) | High |
| SS-019 | Cross-site scripting (XSS) pattern | Initial Access (T1189) | Medium |
| SS-020 | Off-hours admin login | Initial Access (T1078) | Medium |
| SS-021 | Login from flagged IP | Initial Access (T1078) | Medium |
| SS-022 | Multiple account lockouts | Credential Access (T1110) | Medium |
| SS-023 | Mass file deletion | Impact (T1485) | High |
| SS-024 | Removable media use | Initial Access (T1091) | Low |
| SS-025 | Kerberos golden-ticket anomaly | Credential Access (T1558.001) | High |
| SS-026 | Cloud IAM user / key created | Persistence (T1136.003) | High |
| SS-027 | Cloud storage made public | Collection (T1530) | High |
| SS-028 | Beaconing to external host | Command and Control (T1071.001) | Medium |

Run `python3 socseeker.py rules` for the full list with descriptions.

## Sample logs

| File | Contents | Expected result |
|------|----------|-----------------|
| `samples/mixed.jsonl` | 120 events covering every rule | 28 incidents (all 28 rules fire) |
| `samples/bruteforce.jsonl` | 6 failed logins + 1 success | 2 incidents (SS-001, SS-007) |
| `samples/syslog-sample.log` | sshd/sudo syslog lines | 3 incidents (SS-001, SS-003, SS-007) |
| `samples/benign.jsonl` | Normal daytime activity | 0 incidents |

## Scoring

Incident score = rule-severity base (Critical 90, High 70, Medium 50,
Low 25) + up to 10 points for the number of events behind it, capped at 100.
Incidents are grouped by (rule, entity) and sorted by score, highest first.

## Tests

```bash
python3 -m unittest discover -s tests -v
# 88 tests, all passing
```

The suite covers timestamp parsing, JSON/syslog normalization, every rule
(positive and negative cases), window thresholds, incident grouping and
scoring, report rendering, and the CLI end-to-end (including stdin and
`--output`).

## Limitations — read before relying on this

* **Sample indicator lists only.** The known-bad hash list (SS-005) contains
  only the harmless EICAR test-file hashes, and the flagged-IP list (SS-021)
  uses TEST-NET documentation ranges. They exist so the tool is demonstrable
  offline — replace them with real threat intelligence before production use.
* **Rule-based, not AI.** There is no LLM investigation, no baselining and no
  learning: a rule either matches or it doesn't. A clean report means "these
  rules saw nothing", not "the environment is clean".
* **No live ingestion.** SocSeeker reads files you hand it. It does not tail
  logs, connect to a SIEM, or take any action on any system.
* **Timestamps** in syslog lines without a year assume the current year, UTC.

## License

MIT — see [LICENSE](LICENSE).
