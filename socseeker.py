#!/usr/bin/env python3
"""SocSeeker — lightweight offline SOC triage CLI.

Normalizes supplied log/telemetry files (JSON Lines / syslog-style),
runs a built-in detection-rule library, groups firings into incidents,
scores severity, maps each incident to MITRE ATT&CK tactics, and proposes
a response action that a human must approve.

SocSeeker NEVER auto-remediates. Every proposed action requires explicit
human approval before anything is done.

Authorized use only — analyse only logs you own or have permission to analyse.

Inspired by the concept of AiSOC (https://github.com/beenuar/AiSOC, MIT,
by beenuar) — an open-source self-hostable AI SOC. SocSeeker is original
code written from that concept; it is NOT a copy of AiSOC. AiSOC is a full
AI SOC with LLM agents, Kafka and Docker; SocSeeker is a small offline
rule-based triage tool with no API keys, no Docker and no model downloads.

License: MIT. See LICENSE.
"""

import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

__version__ = "1.0.0"
TOOL_NAME = "SocSeeker"

AUTHORIZED_USE_NOTICE = (
    "Authorized use only — analyse only logs you own or have permission "
    "to analyse."
)
HUMAN_APPROVAL_NOTICE = (
    "All proposed response actions require explicit human approval. "
    "SocSeeker never auto-remediates."
)

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1}
SEVERITY_BASE_SCORE = {"critical": 90, "high": 70, "medium": 50, "low": 25}

# ---------------------------------------------------------------------------
# Demo / sample indicator lists.
# These are SMALL, clearly-labelled sample lists so the tool is demonstrable
# offline. They are NOT a production threat-intelligence feed. Replace them
# with your own intel before relying on SS-005 / SS-021 in production.
# ---------------------------------------------------------------------------

# EICAR test-file hashes (the standard, harmless anti-malware test file).
KNOWN_BAD_HASHES = {
    # MD5 of the EICAR test file.
    "44d88612fea8a8f36de82e1278abb02f",
    # SHA-256 of the EICAR test file.
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
}

# Sample flagged IPs (TEST-NET documentation ranges, RFC 5737 — not real
# attacker infrastructure). Replace with your own blocklist in production.
FLAGGED_IPS = {"203.0.113.99", "198.51.100.77"}

SUSPICIOUS_PORTS = {4444, 1337, 31337, 6667, 5555, 1234}

# ---------------------------------------------------------------------------
# Event model + normalization
# ---------------------------------------------------------------------------

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
USER_RE = re.compile(r"\buser(?:name)?[=: ]+([A-Za-z0-9_.\-@]+)", re.IGNORECASE)
FOR_USER_RE = re.compile(r"\bfor\s+([A-Za-z0-9_.\-@]+)\b", re.IGNORECASE)


def parse_timestamp(value):
    """Parse an ISO-8601 string, epoch number, or syslog-style stamp.

    Returns an aware datetime in UTC, or None if unparseable.
    """
    if value is None:
        return None
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(value, tz=timezone.utc)
        except (ValueError, OSError, OverflowError):
            return None
    text = str(value).strip()
    if not text:
        return None
    # Epoch as a string.
    if re.fullmatch(r"\d{10}(\.\d+)?", text):
        try:
            return datetime.fromtimestamp(float(text), tz=timezone.utc)
        except (ValueError, OSError, OverflowError):
            return None
    candidate = text
    if candidate.endswith("Z"):
        candidate = candidate[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(candidate)
    except ValueError:
        dt = None
    if dt is not None:
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    # Syslog "Nov 28 15:30:00" — assume the current year, UTC.
    for fmt in ("%b %d %H:%M:%S", "%b %d %Y %H:%M:%S", "%Y-%m-%d %H:%M:%S"):
        try:
            dt = datetime.strptime(text, fmt)
            if dt.year == 1900:
                dt = dt.replace(year=datetime.now(timezone.utc).year)
            return dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


@dataclass
class Event:
    """One normalized telemetry event."""

    raw: str = ""
    ts: object = None  # datetime | None
    timestamp: str = ""
    host: str = ""
    user: str = ""
    src_ip: str = ""
    dst_ip: str = ""
    dst_port: int = 0
    action: str = ""
    outcome: str = ""
    event_type: str = ""
    message: str = ""
    bytes_out: int = 0
    location: str = ""
    file_hash: str = ""
    process: str = ""
    extra: dict = field(default_factory=dict)
    source_file: str = ""
    line_no: int = 0

    def entity(self):
        """Primary entity key for grouping: user, else src IP, else host."""
        return self.user or self.src_ip or self.host or "unknown"


def _first(mapping, *keys, default=""):
    for key in keys:
        value = mapping.get(key)
        if value is not None and value != "":
            return value
    return default


def _to_int(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError):
        try:
            return int(float(value))
        except (TypeError, ValueError):
            return default


def normalize_json_event(obj, raw, source_file="", line_no=0):
    """Normalize one JSON object into an Event (flexible field names)."""
    if not isinstance(obj, dict):
        return None
    ts = parse_timestamp(
        _first(obj, "timestamp", "time", "ts", "@timestamp", "event_time")
    )
    action = str(_first(obj, "action", "event", "event_type", "type", "")).lower()
    event_type = str(_first(obj, "event_type", "category", "type", "")).lower()
    if not action:
        action = event_type
    message = str(_first(obj, "message", "msg", "description", "detail", ""))
    # Infer action/outcome from common message wording when fields are absent.
    lowered = message.lower()
    outcome = str(_first(obj, "outcome", "result", "status", "")).lower()
    if not outcome:
        if "failed" in lowered or "failure" in lowered or "denied" in lowered:
            outcome = "failure"
        elif "success" in lowered or "accepted" in lowered or "granted" in lowered:
            outcome = "success"
    if not action:
        if "failed password" in lowered or "login failed" in lowered:
            action = "login_failed"
        elif "accepted password" in lowered or "login success" in lowered:
            action = "login_success"
        elif "sudo" in lowered:
            action = "sudo"
        elif "powershell" in lowered:
            action = "powershell"
    src_ip = str(_first(obj, "src_ip", "source_ip", "src", "client_ip", "ip", ""))
    dst_ip = str(_first(obj, "dst_ip", "dest_ip", "destination_ip", "dst", ""))
    ips_in_msg = IP_RE.findall(message)
    if not src_ip and ips_in_msg:
        src_ip = ips_in_msg[0]
    if not dst_ip and len(ips_in_msg) > 1:
        dst_ip = ips_in_msg[1]
    user = str(_first(obj, "user", "username", "actor", "account", ""))
    if not user:
        match = USER_RE.search(message) or FOR_USER_RE.search(message)
        if match:
            user = match.group(1)
    return Event(
        raw=raw,
        ts=ts,
        timestamp=ts.isoformat() if ts else str(_first(obj, "timestamp", "time", "")),
        host=str(_first(obj, "host", "hostname", "device", "")),
        user=user,
        src_ip=src_ip,
        dst_ip=dst_ip,
        dst_port=_to_int(_first(obj, "dst_port", "dest_port", "port", 0)),
        action=action,
        outcome=outcome,
        event_type=event_type or action,
        message=message,
        bytes_out=_to_int(_first(obj, "bytes_out", "bytes", "bytes_sent", 0)),
        location=str(_first(obj, "location", "country", "city", "geo", "")),
        file_hash=str(_first(obj, "hash", "sha256", "md5", "file_hash", "")).lower(),
        process=str(_first(obj, "process", "process_name", "program", "")),
        extra={k: v for k, v in obj.items()},
        source_file=source_file,
        line_no=line_no,
    )


SYSLOG_RE = re.compile(
    r"^(?:(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
    r"|(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?))"
    r"\s+(\S+)\s+([A-Za-z0-9_.\-/]+?)(?:\[(\d+)\])?:\s*(.*)$"
)


def parse_syslog_line(line, source_file="", line_no=0):
    """Parse one syslog-style line into an Event, or None if no match."""
    match = SYSLOG_RE.match(line.strip())
    if not match:
        return None
    stamp, iso_stamp, host, process, _pid, message = match.groups()
    ts = parse_timestamp(iso_stamp or stamp)
    lowered = message.lower()
    ips = IP_RE.findall(message)
    user = ""
    m = re.search(r"\bfor\s+(?:user\s+)?([A-Za-z0-9_.\-@]+)", message, re.IGNORECASE)
    if m:
        user = m.group(1)
    else:
        m = USER_RE.search(message)
        if m:
            user = m.group(1)
    action, outcome = "", ""
    if "failed password" in lowered or "authentication failure" in lowered:
        action, outcome = "login_failed", "failure"
    elif "accepted password" in lowered or "accepted publickey" in lowered:
        action, outcome = "login_success", "success"
    elif "sudo" in lowered or process.lower() == "sudo":
        action = "sudo"
        outcome = "success" if "command" in lowered else ""
    elif "session opened" in lowered:
        action, outcome = "session_opened", "success"
    elif "session closed" in lowered:
        action, outcome = "session_closed", "success"
    elif "invalid user" in lowered:
        action, outcome = "login_failed", "failure"
    else:
        action = "syslog"
    src_ip = ""
    from_match = re.search(r"\bfrom\s+(\d{1,3}(?:\.\d{1,3}){3})", message)
    if from_match:
        src_ip = from_match.group(1)
    elif ips:
        src_ip = ips[0]
    return Event(
        raw=line.rstrip("\n"),
        ts=ts,
        timestamp=ts.isoformat() if ts else (iso_stamp or stamp or ""),
        host=host or "",
        user=user,
        src_ip=src_ip,
        dst_ip="",
        dst_port=0,
        action=action,
        outcome=outcome,
        event_type="syslog",
        message=message,
        bytes_out=0,
        location="",
        file_hash="",
        process=process or "",
        extra={},
        source_file=source_file,
        line_no=line_no,
    )


def load_events(path):
    """Load events from a file (JSON Lines and/or syslog lines).

    Returns (events, skipped_count). A line is tried as JSON first, then
    as syslog; lines matching neither are counted as skipped, not fatal.
    """
    events, skipped = [], 0
    text = Path(path).read_text(encoding="utf-8", errors="replace")
    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        event = None
        if stripped.startswith("{"):
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError:
                obj = None
            if obj is not None:
                event = normalize_json_event(
                    obj, stripped, source_file=str(path), line_no=line_no
                )
        if event is None:
            event = parse_syslog_line(
                stripped, source_file=str(path), line_no=line_no
            )
        if event is None:
            skipped += 1
        else:
            events.append(event)
    events.sort(key=lambda e: (e.ts is None, e.ts))
    return events, skipped


def load_events_from_text(text, source_file="<text>"):
    """Same as load_events, but from an in-memory string (used by tests)."""
    events, skipped = [], 0
    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        event = None
        if stripped.startswith("{"):
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError:
                obj = None
            if obj is not None:
                event = normalize_json_event(
                    obj, stripped, source_file=source_file, line_no=line_no
                )
        if event is None:
            event = parse_syslog_line(
                stripped, source_file=source_file, line_no=line_no
            )
        if event is None:
            skipped += 1
        else:
            events.append(event)
    events.sort(key=lambda e: (e.ts is None, e.ts))
    return events, skipped


# ---------------------------------------------------------------------------
# Detection rules
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    rule_id: str
    entity: str
    first_seen: str = ""
    last_seen: str = ""
    count: int = 1
    evidence: list = field(default_factory=list)  # raw event lines
    details: str = ""


@dataclass
class Rule:
    id: str
    name: str
    tactic: str  # MITRE ATT&CK tactic
    technique: str  # MITRE ATT&CK technique id
    severity: str  # critical | high | medium | low
    description: str
    response: str  # proposed action — human approval required
    kind: str  # "event" (per-event) or "window" (across events)
    check_event: object = None  # fn(Event) -> str|None (detail)
    check_window: object = None  # fn(list[Event]) -> list[Finding]


def _finding(rule, entity, events, details):
    raws = [e.raw for e in events]
    stamps = [e.timestamp for e in events if e.timestamp]
    return Finding(
        rule_id=rule.id,
        entity=entity or "unknown",
        first_seen=min(stamps) if stamps else "",
        last_seen=max(stamps) if stamps else "",
        count=len(events),
        evidence=raws,
        details=details,
    )


def _window_groups(events, key_fn, window, min_count):
    """Sliding-window grouping: groups of >= min_count events sharing a key
    inside `window`. Returns list of (key, [events]) — one per key, using
    the densest window found for that key."""
    by_key = defaultdict(list)
    for event in events:
        if event.ts is None:
            continue
        by_key[key_fn(event)].append(event)
    results = []
    for key, group in by_key.items():
        group.sort(key=lambda e: e.ts)
        best = []
        start = 0
        for end in range(len(group)):
            while group[end].ts - group[start].ts > window:
                start += 1
            window_events = group[start : end + 1]
            if len(window_events) > len(best):
                best = window_events
        if len(best) >= min_count:
            results.append((key, best))
    return results


def _is_failed_login(e):
    return e.action in ("login_failed", "auth_failed", "failed_login") or (
        "login" in e.action and e.outcome == "failure"
    )


def _is_success_login(e):
    return e.action in ("login_success", "auth_success", "successful_login") or (
        "login" in e.action and e.outcome == "success"
    )


# --- window rules ----------------------------------------------------------

def _check_brute_force(events):
    out = []
    for (user, ip), group in _window_groups(
        [e for e in events if _is_failed_login(e)],
        key_fn=lambda e: (e.user or "unknown", e.src_ip or "unknown"),
        window=timedelta(minutes=10),
        min_count=5,
    ):
        out.append(_finding(RULES_BY_ID["SS-001"], f"{user} from {ip}", group,
                            f"{len(group)} failed logins in 10 minutes"))
    return out


def _check_impossible_travel(events):
    out = []
    logins = [e for e in events if _is_success_login(e) and e.user and e.location]
    by_user = defaultdict(list)
    for e in logins:
        by_user[e.user].append(e)
    for user, group in by_user.items():
        group.sort(key=lambda e: e.ts or datetime.min.replace(tzinfo=timezone.utc))
        for a, b in zip(group, group[1:]):
            if a.ts is None or b.ts is None:
                continue
            if a.location != b.location and (b.ts - a.ts) <= timedelta(minutes=60):
                out.append(_finding(
                    RULES_BY_ID["SS-002"], user, [a, b],
                    f"Successful logins from {a.location} and {b.location} "
                    f"{int((b.ts - a.ts).total_seconds() // 60)} minutes apart"))
                break
    return out


def _check_success_after_bruteforce(events):
    out = []
    failures = [e for e in events if _is_failed_login(e)]
    successes = [e for e in events if _is_success_login(e)]
    for s in successes:
        if s.ts is None:
            continue
        prior = [f for f in failures
                 if f.user == s.user and f.src_ip == s.src_ip and f.ts is not None
                 and timedelta(0) <= (s.ts - f.ts) <= timedelta(minutes=30)]
        if len(prior) >= 5:
            out.append(_finding(RULES_BY_ID["SS-007"],
                                f"{s.user or 'unknown'} from {s.src_ip or 'unknown'}",
                                prior + [s],
                                f"Successful login after {len(prior)} failed logins "
                                f"in the previous 30 minutes"))
    return out


def _check_port_scan(events):
    out = []
    conns = [e for e in events if e.src_ip and e.dst_port]
    for ip, group in _window_groups(
        conns, key_fn=lambda e: e.src_ip,
        window=timedelta(minutes=5), min_count=20,
    ):
        ports = {e.dst_port for e in group}
        if len(ports) >= 20:
            out.append(_finding(RULES_BY_ID["SS-012"], ip, group,
                                f"{len(ports)} distinct destination ports in 5 minutes"))
    return out


def _check_lateral_movement(events):
    out = []
    logins = [e for e in events if _is_success_login(e) and e.user and e.host]
    for user, group in _window_groups(
        logins, key_fn=lambda e: e.user,
        window=timedelta(minutes=30), min_count=3,
    ):
        hosts = {e.host for e in group}
        if len(hosts) >= 3:
            out.append(_finding(RULES_BY_ID["SS-011"], user, group,
                                f"Successful logins to {len(hosts)} distinct hosts "
                                f"({', '.join(sorted(hosts))}) in 30 minutes"))
    return out


def _check_exfiltration(events):
    out = []
    big = [e for e in events if e.bytes_out >= 100 * 1024 * 1024]
    for e in big:
        out.append(_finding(RULES_BY_ID["SS-004"], e.entity(), [e],
                            f"Single transfer of {e.bytes_out} bytes out "
                            f"(threshold 100 MB)"))
    transfers = [e for e in events if e.bytes_out > 0 and (e.user or e.host)]
    for key, group in _window_groups(
        transfers, key_fn=lambda e: e.user or e.host,
        window=timedelta(hours=1), min_count=2,
    ):
        total = sum(e.bytes_out for e in group)
        if total >= 500 * 1024 * 1024:
            out.append(_finding(RULES_BY_ID["SS-004"], key, group,
                                f"{total} bytes exfiltrated in 1 hour "
                                f"(threshold 500 MB)"))
    return out


def _check_lockouts(events):
    out = []
    locked = [e for e in events
              if e.action in ("account_locked", "account_lockout")
              or "account locked" in e.message.lower()
              or "lockout" in e.message.lower()]
    for user, group in _window_groups(
        locked, key_fn=lambda e: e.user or "unknown",
        window=timedelta(hours=1), min_count=3,
    ):
        out.append(_finding(RULES_BY_ID["SS-022"], user, group,
                            f"{len(group)} account lockouts in 1 hour"))
    return out


def _check_mass_delete(events):
    out = []
    deletes = [e for e in events
               if e.action in ("file_deleted", "file_delete")
               or "file deleted" in e.message.lower()]
    for key, group in _window_groups(
        deletes, key_fn=lambda e: e.user or e.host or "unknown",
        window=timedelta(minutes=10), min_count=50,
    ):
        out.append(_finding(RULES_BY_ID["SS-023"], key, group,
                            f"{len(group)} files deleted in 10 minutes — "
                            f"possible ransomware-style mass deletion"))
    return out


def _check_beaconing(events):
    out = []
    conns = [e for e in events if e.src_ip and e.dst_ip and e.ts is not None]
    by_pair = defaultdict(list)
    for e in conns:
        by_pair[(e.host or e.src_ip, e.dst_ip)].append(e)
    for (host, dst), group in by_pair.items():
        if len(group) < 8:
            continue
        group.sort(key=lambda e: e.ts)
        gaps = [(b.ts - a.ts).total_seconds()
                for a, b in zip(group, group[1:])]
        if not gaps or any(g <= 0 for g in gaps):
            continue
        ordered = sorted(gaps)
        median = ordered[len(ordered) // 2]
        if median < 30 or median > 3600:
            continue
        # Longest run of consecutive gaps close to the median gap: a
        # beacon stays regular even when one stray connection joins the pair.
        best_run, run = 1, 1
        for gap in gaps:
            if abs(gap - median) <= 0.20 * median:
                run += 1
                best_run = max(best_run, run)
            else:
                run = 1
        if best_run >= 7:
            out.append(_finding(
                RULES_BY_ID["SS-028"], f"{host} -> {dst}", group,
                f"{len(group)} callbacks to {dst} at near-regular "
                f"~{int(median)}s intervals — possible beaconing"))
    return out


def _check_dns_tunneling(events):
    out = []
    queries = [e for e in events
               if e.action in ("dns_query", "dns") or "dns" in e.action]
    for e in queries:
        query = e.extra.get("query", "") or e.message
        labels = str(query).strip().split(".")
        if len(str(query)) >= 60 or len(labels) >= 6:
            out.append(_finding(RULES_BY_ID["SS-013"], e.entity(), [e],
                                f"Unusually long DNS query ({len(str(query))} chars, "
                                f"{len(labels)} labels): {str(query)[:80]}"))
    return out


# --- event rules -----------------------------------------------------------

def _ev_contains(*needles):
    def check(e):
        text = (e.message + " " + e.action + " " + e.process).lower()
        return next((n for n in needles if n in text), None)
    return check


def _rule_event(rule, detail_fn):
    def check(e):
        detail = detail_fn(e)
        return detail
    return check


RULES = [
    Rule("SS-001", "Brute-force login",
         "Credential Access", "T1110.001", "high",
         "Many failed logins for one account / source in a short window.",
         "Block the source IP at the firewall and force a password reset for "
         "the account. Confirm with the user first — do NOT lock the account "
         "without approval.", "window", check_window=_check_brute_force),
    Rule("SS-002", "Impossible travel",
         "Initial Access", "T1078", "high",
         "Same account logs in successfully from two distant locations too "
         "quickly to travel between them.",
         "Force re-authentication (MFA), revoke active sessions and review "
         "the account for compromise.", "window",
         check_window=_check_impossible_travel),
    Rule("SS-003", "Privilege escalation",
         "Privilege Escalation", "T1068", "high",
         "A user gains admin/root rights, is added to an admin group, or "
         "runs sudo to root.",
         "Revoke the elevated rights, review how escalation happened, and "
         "audit the account's recent actions.", "event",
         check_event=lambda e: (
             "sudo to root / admin group change detected"
             if (e.action == "sudo" and "root" in e.message.lower())
             or e.action in ("privilege_escalation", "admin_group_add")
             or "added to sudoers" in e.message.lower()
             or "added to admin" in e.message.lower()
             else None)),
    Rule("SS-004", "Data exfiltration pattern",
         "Exfiltration", "T1041", "high",
         "Very large outbound transfer, or a large total volume out in an hour.",
         "Isolate the host from the network, preserve logs, and review what "
         "data left the network.", "window", check_window=_check_exfiltration),
    Rule("SS-005", "Malware hash match",
         "Execution", "T1204.002", "critical",
         "A file hash in the logs matches the built-in sample known-bad list.",
         "Quarantine the host, isolate it from the network, and run a full "
         "malware scan. Treat the sample list as a demo — confirm with real "
         "threat intel before acting.", "event",
         check_event=lambda e: (
             f"File hash {e.file_hash} matches the known-bad sample list"
             if e.file_hash and e.file_hash in KNOWN_BAD_HASHES else None)),
    Rule("SS-006", "Failed logins from a new source",
         "Credential Access", "T1110", "medium",
         "Failed logins from a source IP never seen before for that account.",
         "Watch the account, alert the user, and consider blocking the "
         "source IP if failures continue.", "event",
         check_event=lambda e: (
             "Failed login from a first-seen source IP"
             if _is_failed_login(e) and e.extra.get("first_seen_ip") is True
             else None)),
    Rule("SS-007", "Successful login after brute force",
         "Initial Access", "T1078", "high",
         "A login succeeds shortly after many failures for the same account.",
         "Assume the account may be compromised: force a password reset and "
         "revoke sessions after human review.", "window",
         check_window=_check_success_after_bruteforce),
    Rule("SS-008", "New admin account created",
         "Persistence", "T1136", "high",
         "A new account with admin privileges was created.",
         "Verify the account was created by an authorized admin; disable it "
         "if it was not.", "event",
         check_event=lambda e: (
             "New admin account created"
             if e.action in ("user_created", "account_created")
             and ("admin" in e.message.lower() or "root" in e.message.lower()
                  or str(e.extra.get("role", "")).lower() == "admin")
             else None)),
    Rule("SS-009", "Security tool disabled",
         "Defense Evasion", "T1562.001", "high",
         "Antivirus / EDR / logging service was stopped or disabled.",
         "Re-enable the security tool, check who stopped it, and scan the "
         "host for tampering.", "event",
         check_event=lambda e: (
             "Security tool stopped or disabled"
             if (("defender" in e.message.lower() or "antivirus" in e.message.lower()
                   or "edr" in e.message.lower())
                  and ("disabled" in e.message.lower() or "stopped" in e.message.lower()
                       or "service stopped" in e.message.lower()))
             or e.action in ("av_disabled", "security_tool_disabled")
             else None)),
    Rule("SS-010", "Suspicious encoded PowerShell",
         "Execution", "T1059.001", "high",
         "PowerShell launched with an encoded command or a Base64 payload.",
         "Isolate the host, capture the decoded command for review, and "
         "check for persistence.", "event",
         check_event=lambda e: (
             "Encoded PowerShell command detected"
             if "powershell" in (e.message + " " + e.process).lower()
             and ("-enc" in e.message.lower()
                  or "encodedcommand" in e.message.lower()
                  or "frombase64string" in e.message.lower())
             else None)),
    Rule("SS-011", "Lateral movement",
         "Lateral Movement", "T1021", "high",
         "One account logs in to many different hosts in a short window.",
         "Isolate the affected hosts, revoke the account's sessions, and "
         "review each hop.", "window", check_window=_check_lateral_movement),
    Rule("SS-012", "Port scan",
         "Discovery", "T1046", "medium",
         "One source contacts many distinct destination ports quickly.",
         "Block the scanning source at the firewall and check whether any "
         "service answered.", "window", check_window=_check_port_scan),
    Rule("SS-013", "DNS tunneling pattern",
         "Command and Control", "T1071.004", "medium",
         "Unusually long or deeply-nested DNS queries, typical of tunneling.",
         "Block the queried domain at the resolver and inspect the host's "
         "DNS traffic.", "window", check_window=_check_dns_tunneling),
    Rule("SS-014", "Unusual outbound connection",
         "Command and Control", "T1071.001", "medium",
         "Outbound connection to a suspicious port or a flagged destination.",
         "Block the destination, inspect the process that connected, and "
         "review the host.", "event",
         check_event=lambda e: (
             f"Outbound connection to suspicious port {e.dst_port}"
             if e.dst_port in SUSPICIOUS_PORTS
             or (e.dst_ip in FLAGGED_IPS and e.action in ("connection", "connect", "outbound"))
             else None)),
    Rule("SS-015", "Credential dumping tool",
         "Credential Access", "T1003.001", "critical",
         "A known credential-dumping tool or LSASS access pattern appears.",
         "Isolate the host immediately, force password resets for accounts "
         "on it, and treat credentials as compromised.", "event",
         check_event=lambda e: (
             "Credential dumping tooling detected"
             if any(n in (e.message + " " + e.process).lower()
                    for n in ("mimikatz", "sekurlsa", "lsass", "ntdsutil"))
             else None)),
    Rule("SS-016", "Persistence mechanism created",
         "Persistence", "T1053", "medium",
         "A new scheduled task, cron job or startup entry was created.",
         "Review the task's command; remove it if it was not authorized.",
         "event",
         check_event=lambda e: (
             "New persistence mechanism created"
             if e.action in ("scheduled_task_created", "cron_created", "persistence_created")
             or "schtasks" in e.message.lower()
             or "run key" in e.message.lower()
             else None)),
    Rule("SS-017", "Web shell / suspicious web request",
         "Initial Access", "T1505.003", "high",
         "A web request carries shell-execution or traversal markers.",
         "Block the source IP, take the affected page offline for review, "
         "and check for uploaded files.", "event",
         check_event=lambda e: (
             "Web shell / traversal pattern in HTTP request"
             if any(n in e.message.lower()
                    for n in ("cmd=", "shell=", "/bin/sh", "..%2f", "..\\",
                              " webshell", "c99", "r57"))
             else None)),
    Rule("SS-018", "SQL injection pattern",
         "Initial Access", "T1190", "high",
         "A request carries classic SQL injection markers.",
         "Block the source IP, review the application's input handling, and "
         "check database logs for successful injection.", "event",
         check_event=lambda e: (
             "SQL injection pattern in request"
             if any(n in e.message.lower()
                    for n in ("' or 1=1", "union select", "drop table",
                              "'--", "%27", "or '1'='1"))
             else None)),
    Rule("SS-019", "Cross-site scripting (XSS) pattern",
         "Initial Access", "T1189", "medium",
         "A request carries script-injection markers.",
         "Block the source, review the page's output encoding, and check "
         "whether the payload was stored.", "event",
         check_event=lambda e: (
             "XSS pattern in request"
             if any(n in e.message.lower()
                    for n in ("<script", "onerror=", "javascript:", "<img src=x"))
             else None)),
    Rule("SS-020", "Off-hours admin login",
         "Initial Access", "T1078", "medium",
         "An admin/root login succeeded outside normal hours (00:00–05:00).",
         "Confirm the login with the admin; revoke the session if it was "
         "not them.", "event",
         check_event=lambda e: (
             "Off-hours admin login"
             if _is_success_login(e)
             and e.user.lower() in ("root", "admin", "administrator")
             and e.ts is not None and 0 <= e.ts.hour < 5
             else None)),
    Rule("SS-021", "Login from flagged IP",
         "Initial Access", "T1078", "medium",
         "A login came from an IP on the built-in sample flagged list.",
         "Block the IP and force re-authentication for the account. The "
         "flagged list is a small demo sample — confirm with real intel.",
         "event",
         check_event=lambda e: (
             f"Login from flagged IP {e.src_ip}"
             if _is_success_login(e) and e.src_ip in FLAGGED_IPS
             else None)),
    Rule("SS-022", "Multiple account lockouts",
         "Credential Access", "T1110", "medium",
         "The same account was locked out several times in an hour.",
         "Contact the account owner; if they did not trigger the lockouts, "
         "treat it as a password attack and review the source IPs.",
         "window", check_window=_check_lockouts),
    Rule("SS-023", "Mass file deletion",
         "Impact", "T1485", "high",
         "Very many files deleted in a short window — ransomware-like.",
         "Isolate the host NOW, stop the deleting process, and start "
         "recovery from backups after human approval.", "window",
         check_window=_check_mass_delete),
    Rule("SS-024", "Removable media use",
         "Initial Access", "T1091", "low",
         "A USB / removable device was mounted, possibly with file copies.",
         "Review what was copied to or from the device and scan it before "
         "it is used again.", "event",
         check_event=lambda e: (
             "Removable media mounted"
             if e.action in ("usb_mounted", "removable_media_mounted")
             or "usb device" in e.message.lower()
             else None)),
    Rule("SS-025", "Kerberos golden-ticket anomaly",
         "Credential Access", "T1558.001", "high",
         "A Kerberos ticket with an abnormal lifetime, or krbtgt access.",
         "Reset the krbtgt account password twice, revoke tickets, and "
         "hunt for forged tickets.", "event",
         check_event=lambda e: (
             "Abnormal Kerberos ticket"
             if "krbtgt" in e.message.lower()
             or (_to_int(e.extra.get("ticket_lifetime_hours", 0)) > 10
                 and "kerberos" in (e.message + " " + e.action).lower())
             else None)),
    Rule("SS-026", "Cloud IAM user / key created",
         "Persistence", "T1136.003", "high",
         "A new cloud IAM user or access key was created.",
         "Verify the change was authorized; disable the key/user if not.",
         "event",
         check_event=lambda e: (
             "New cloud IAM user or access key"
             if e.action in ("iam_user_created", "access_key_created")
             or ("access key created" in e.message.lower())
             else None)),
    Rule("SS-027", "Cloud storage made public",
         "Collection", "T1530", "high",
         "A cloud storage bucket/policy was changed to allow public access.",
         "Revert the bucket to private immediately after approval and audit "
         "what was exposed.", "event",
         check_event=lambda e: (
             "Cloud storage made public"
             if e.action in ("bucket_made_public", "bucket_policy_changed")
             and "public" in e.message.lower()
             else None)),
    Rule("SS-028", "Beaconing to external host",
         "Command and Control", "T1071.001", "medium",
         "Regular, repeating callbacks to one external host — C2 beaconing.",
         "Block the destination host, isolate the beaconing machine, and "
         "capture traffic for analysis.", "window",
         check_window=_check_beaconing),
]

RULES_BY_ID = {r.id: r for r in RULES}


def run_rules(events):
    """Run every rule over the events. Returns a list of Findings."""
    findings = []
    for rule in RULES:
        if rule.kind == "event":
            for event in events:
                detail = rule.check_event(event)
                if detail:
                    findings.append(_finding(
                        rule, event.entity(), [event], detail))
        else:
            findings.extend(rule.check_window(events))
    findings.sort(key=lambda f: (f.first_seen, f.rule_id))
    return findings


# ---------------------------------------------------------------------------
# Incidents: grouping, scoring, MITRE mapping
# ---------------------------------------------------------------------------

def score_incident(severity, event_count):
    """0–100 score: rule severity base + a small bump for volume."""
    base = SEVERITY_BASE_SCORE[severity]
    bump = min(10, max(0, event_count - 1))
    return min(100, base + bump)


def group_incidents(findings, min_severity=None):
    """Group findings into incidents by (rule, entity).

    Returns incidents sorted by score (highest first), each a dict.
    """
    if min_severity is not None:
        floor = SEVERITY_ORDER[min_severity]
        findings = [f for f in findings
                    if SEVERITY_ORDER[RULES_BY_ID[f.rule_id].severity] >= floor]
    grouped = defaultdict(list)
    for finding in findings:
        grouped[(finding.rule_id, finding.entity)].append(finding)
    incidents = []
    for (rule_id, entity), group in grouped.items():
        rule = RULES_BY_ID[rule_id]
        total_events = sum(f.count for f in group)
        stamps = [s for f in group for s in (f.first_seen, f.last_seen) if s]
        evidence = []
        for f in group:
            evidence.extend(f.evidence)
        incidents.append({
            "id": "",
            "title": f"{rule.name} — {entity}",
            "rule_ids": [rule_id],
            "rule_names": [rule.name],
            "severity": rule.severity,
            "score": score_incident(rule.severity, total_events),
            "tactics": [rule.tactic],
            "techniques": [rule.technique],
            "entities": [entity],
            "first_seen": min(stamps) if stamps else "",
            "last_seen": max(stamps) if stamps else "",
            "event_count": total_events,
            "finding_count": len(group),
            "details": "; ".join(sorted({f.details for f in group if f.details})),
            "recommended_response": rule.response,
            "response_status": "PENDING HUMAN APPROVAL — no action taken",
            "evidence": evidence[:20],
            "evidence_total": len(evidence),
        })
    incidents.sort(key=lambda i: (-i["score"], i["first_seen"]))
    for idx, incident in enumerate(incidents, start=1):
        incident["id"] = f"INC-{idx:04d}"
    return incidents


def analyze(events, skipped=0, source="", min_severity=None):
    """Full pipeline: rules -> incidents -> result dict."""
    findings = run_rules(events)
    incidents = group_incidents(findings, min_severity=min_severity)
    by_severity = Counter(i["severity"] for i in incidents)
    return {
        "tool": TOOL_NAME,
        "version": __version__,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "source": source,
        "authorized_use_notice": AUTHORIZED_USE_NOTICE,
        "human_approval_notice": HUMAN_APPROVAL_NOTICE,
        "events_total": len(events),
        "events_skipped": skipped,
        "rules_evaluated": len(RULES),
        "findings_total": len(findings),
        "incidents_total": len(incidents),
        "summary_by_severity": {sev: by_severity.get(sev, 0)
                                for sev in ("critical", "high", "medium", "low")},
        "incidents": incidents,
    }


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def render_text(result):
    """Human-readable incident report."""
    lines = []
    lines.append(f"{TOOL_NAME} v{result['version']} — Incident Triage Report")
    lines.append("=" * 64)
    lines.append(f"Source: {result['source'] or '(stdin / in-memory)'}")
    lines.append(f"Generated: {result['generated_at']}")
    lines.append(f"Events analysed: {result['events_total']} "
                 f"(skipped unparsable lines: {result['events_skipped']})")
    lines.append(f"Rules evaluated: {result['rules_evaluated']}  |  "
                 f"Findings: {result['findings_total']}  |  "
                 f"Incidents: {result['incidents_total']}")
    summary = result["summary_by_severity"]
    lines.append("Severity: " + ", ".join(
        f"{sev}={summary[sev]}" for sev in ("critical", "high", "medium", "low")))
    lines.append("")
    if not result["incidents"]:
        lines.append("No incidents found. No rules fired on the supplied logs.")
        lines.append("This does not prove the environment is clean — it only "
                     "means these rules saw nothing.")
    for inc in result["incidents"]:
        lines.append("-" * 64)
        lines.append(f"[{inc['id']}] {inc['title']}")
        lines.append(f"Severity: {inc['severity'].upper()}  |  Score: {inc['score']}/100  |  "
                     f"Rule: {', '.join(inc['rule_ids'])}")
        lines.append(f"MITRE ATT&CK: {', '.join(inc['tactics'])} "
                     f"({', '.join(inc['techniques'])})")
        lines.append(f"Entities: {', '.join(inc['entities'])}")
        lines.append(f"First seen: {inc['first_seen']}  |  Last seen: {inc['last_seen']}")
        lines.append(f"Events: {inc['event_count']}  |  Findings: {inc['finding_count']}")
        if inc["details"]:
            lines.append(f"Details: {inc['details']}")
        lines.append(f"Recommended response: {inc['recommended_response']}")
        lines.append(f"Response status: {inc['response_status']}")
        if inc["evidence"]:
            shown = inc["evidence"]
            lines.append(f"Evidence ({inc['evidence_total']} lines, showing {len(shown)}):")
            for raw in shown[:5]:
                lines.append(f"  {raw[:200]}")
            if len(shown) > 5:
                lines.append(f"  ... and {len(shown) - 5} more (see JSON output)")
    lines.append("")
    lines.append("-" * 64)
    lines.append(AUTHORIZED_USE_NOTICE)
    lines.append(HUMAN_APPROVAL_NOTICE)
    return "\n".join(lines) + "\n"


def render_json(result):
    return json.dumps(result, indent=2, default=str) + "\n"


def list_rules_text():
    lines = [f"{TOOL_NAME} v{__version__} — Detection Rule Library "
             f"({len(RULES)} rules)", "=" * 64]
    for rule in RULES:
        lines.append(f"{rule.id}  [{rule.severity.upper():8}] {rule.name}")
        lines.append(f"         MITRE: {rule.tactic} ({rule.technique})")
        lines.append(f"         {rule.description}")
    lines.append("")
    lines.append("Sample indicator lists (SS-005 hashes, SS-021 flagged IPs) "
                 "are small labelled demo samples, not production intel.")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _build_parser():
    parser = argparse.ArgumentParser(
        prog="socseeker",
        description="SocSeeker — lightweight offline SOC triage CLI. "
                    "Analyses log files you own or have permission to analyse. "
                    "Proposes responses; a human must approve them.",
    )
    parser.add_argument("--version", action="version",
                        version=f"{TOOL_NAME} {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_analyze = sub.add_parser("analyze", help="Analyse a log file.")
    p_analyze.add_argument("input", help="Log file (JSON Lines / syslog), or - for stdin.")
    p_analyze.add_argument("--format", choices=["text", "json"], default="text",
                           help="Report format (default: text).")
    p_analyze.add_argument("--output", "-o", help="Write the report to this file.")
    p_analyze.add_argument("--min-severity", choices=list(SEVERITY_ORDER),
                           help="Only report incidents at or above this severity.")

    sub.add_parser("rules", help="List the built-in detection rules.")
    p_demo = sub.add_parser("demo", help="Run triage on the bundled sample logs.")
    p_demo.add_argument("--format", choices=["text", "json"], default="text")
    p_demo.add_argument("--output", "-o", help="Write the report to this file.")
    return parser


def _emit(report, output_path):
    if output_path:
        Path(output_path).write_text(report, encoding="utf-8")
        print(f"Report written to {output_path}")
    else:
        print(report, end="")


def main(argv=None):
    args = _build_parser().parse_args(argv)
    if args.command == "rules":
        print(list_rules_text(), end="")
        return 0
    if args.command == "demo":
        sample = Path(__file__).resolve().parent / "samples" / "mixed.jsonl"
        if not sample.exists():
            print(f"Demo sample not found: {sample}", file=sys.stderr)
            return 1
        events, skipped = load_events(sample)
        result = analyze(events, skipped=skipped, source=str(sample))
        report = render_json(result) if args.format == "json" else render_text(result)
        _emit(report, args.output)
        return 0
    if args.command == "analyze":
        if args.input == "-":
            text = sys.stdin.read()
            events, skipped = load_events_from_text(text, source_file="<stdin>")
            source = "<stdin>"
        else:
            path = Path(args.input)
            if not path.exists():
                print(f"Input file not found: {args.input}", file=sys.stderr)
                return 2
            events, skipped = load_events(path)
            source = str(path)
        result = analyze(events, skipped=skipped, source=source,
                         min_severity=args.min_severity)
        report = render_json(result) if args.format == "json" else render_text(result)
        _emit(report, args.output)
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
