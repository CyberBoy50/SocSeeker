#!/usr/bin/env python3
"""Tests for SocSeeker. Run: python3 -m unittest discover -s tests -v"""

import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import socseeker as ss

ROOT = Path(__file__).resolve().parent.parent
BASE = datetime(2026, 11, 28, 10, 0, 0, tzinfo=timezone.utc)


def iso(minutes=0):
    from datetime import timedelta
    return (BASE + timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")


def J(minutes=0, **kw):
    """Build a normalized event from a JSON-style dict."""
    d = {"timestamp": iso(minutes)}
    d.update(kw)
    return ss.normalize_json_event(d, json.dumps(d))


def findings_for(rule_id, events):
    return [f for f in ss.run_rules(events) if f.rule_id == rule_id]


class TestTimestamps(unittest.TestCase):
    def test_iso_z(self):
        dt = ss.parse_timestamp("2026-11-28T10:00:00Z")
        self.assertEqual(dt.hour, 10)
        self.assertIsNotNone(dt.tzinfo)

    def test_iso_offset(self):
        dt = ss.parse_timestamp("2026-11-28T15:00:00+05:00")
        self.assertEqual(dt.hour, 10)  # converted to UTC

    def test_epoch(self):
        dt = ss.parse_timestamp(1764324000)
        self.assertIsNotNone(dt)
        self.assertIsNotNone(dt.tzinfo)

    def test_syslog_stamp(self):
        dt = ss.parse_timestamp("Nov 28 15:30:00")
        self.assertEqual((dt.month, dt.day, dt.hour), (11, 28, 15))

    def test_invalid_returns_none(self):
        self.assertIsNone(ss.parse_timestamp("not a date"))
        self.assertIsNone(ss.parse_timestamp(""))
        self.assertIsNone(ss.parse_timestamp(None))


class TestNormalizeJson(unittest.TestCase):
    def test_flexible_field_names(self):
        e = ss.normalize_json_event(
            {"time": iso(), "hostname": "H1", "username": "alice",
             "source_ip": "1.2.3.4", "event": "login_failed"},
            "{}")
        self.assertEqual((e.host, e.user, e.src_ip), ("H1", "alice", "1.2.3.4"))
        self.assertEqual(e.action, "login_failed")

    def test_outcome_inferred_from_message(self):
        e = J(message="Failed password for alice")
        self.assertEqual(e.outcome, "failure")
        e2 = J(message="Accepted password for alice")
        self.assertEqual(e2.outcome, "success")

    def test_user_extracted_from_message(self):
        e = J(message="Failed password for mallory from 1.2.3.4")
        self.assertEqual(e.user, "mallory")

    def test_ip_extracted_from_message(self):
        e = J(message="Connection from 9.9.9.9 to host")
        self.assertEqual(e.src_ip, "9.9.9.9")

    def test_non_dict_returns_none(self):
        self.assertIsNone(ss.normalize_json_event(["x"], "[]"))

    def test_bytes_and_hash_kept(self):
        e = J(bytes_out=123456, sha256="ABCDEF")
        self.assertEqual(e.bytes_out, 123456)
        self.assertEqual(e.file_hash, "abcdef")

    def test_entity_falls_back(self):
        self.assertEqual(J(host="H1").entity(), "H1")
        self.assertEqual(J(user="u1").entity(), "u1")


class TestSyslog(unittest.TestCase):
    def test_failed_password(self):
        line = ("Nov 28 10:00:01 WEB-01 sshd[1234]: Failed password for alice "
                "from 203.0.113.7 port 51234 ssh2")
        e = ss.parse_syslog_line(line)
        self.assertEqual((e.action, e.outcome), ("login_failed", "failure"))
        self.assertEqual((e.user, e.src_ip), ("alice", "203.0.113.7"))
        self.assertEqual(e.host, "WEB-01")

    def test_accepted_password(self):
        e = ss.parse_syslog_line(
            "Nov 28 10:06:07 WEB-01 sshd[1234]: Accepted password for bob "
            "from 10.0.0.2 port 22 ssh2")
        self.assertEqual((e.action, e.outcome), ("login_success", "success"))

    def test_sudo_line(self):
        e = ss.parse_syslog_line(
            "Nov 28 10:08:09 WEB-01 sudo: alice : TTY=pts/0 ; USER=root ; "
            "COMMAND=/bin/cat /var/log/auth.log")
        self.assertEqual(e.action, "sudo")
        self.assertIn("root", e.message)

    def test_garbage_returns_none(self):
        self.assertIsNone(ss.parse_syslog_line("hello world, no structure"))
        self.assertIsNone(ss.parse_syslog_line(""))

    def test_iso_syslog_stamp(self):
        e = ss.parse_syslog_line(
            "2026-11-28T10:00:00Z WEB-01 sshd[1]: Failed password for u from 1.1.1.1 port 22 ssh2")
        self.assertIsNotNone(e.ts)
        self.assertEqual(e.action, "login_failed")


class TestLoadEvents(unittest.TestCase):
    def test_mixed_json_and_syslog(self):
        text = ('{"timestamp": "2026-11-28T10:00:00Z", "user": "a", '
                '"action": "login_success"}\n'
                'Nov 28 10:01:00 H1 sshd[1]: Failed password for b from 1.1.1.1 port 22 ssh2\n'
                'total garbage line\n')
        events, skipped = ss.load_events_from_text(text)
        self.assertEqual(len(events), 2)
        self.assertEqual(skipped, 1)

    def test_blank_lines_ignored(self):
        events, skipped = ss.load_events_from_text("\n\n   \n")
        self.assertEqual((len(events), skipped), (0, 0))

    def test_broken_json_counts_as_skipped(self):
        events, skipped = ss.load_events_from_text('{"timestamp": broken\n')
        self.assertEqual((len(events), skipped), (0, 1))

    def test_events_sorted_by_time(self):
        events, _ = ss.load_events_from_text(
            '{"timestamp": "2026-11-28T10:05:00Z", "user": "a"}\n'
            '{"timestamp": "2026-11-28T10:01:00Z", "user": "b"}\n')
        self.assertEqual([e.user for e in events], ["b", "a"])

    def test_sample_files_load(self):
        for name in ("bruteforce.jsonl", "mixed.jsonl", "benign.jsonl"):
            events, skipped = ss.load_events(ROOT / "samples" / name)
            self.assertGreater(len(events), 0, name)
            self.assertEqual(skipped, 0, name)
        events, skipped = ss.load_events(ROOT / "samples" / "syslog-sample.log")
        self.assertEqual((len(events), skipped), (9, 0))


class TestEventRules(unittest.TestCase):
    def test_ss003_sudo_to_root(self):
        self.assertEqual(len(findings_for("SS-003", [J(
            user="bob", action="sudo", outcome="success",
            message="sudo: bob : USER=root ; COMMAND=/bin/bash")])), 1)

    def test_ss003_plain_sudo_no_fire(self):
        self.assertEqual(len(findings_for("SS-003", [J(
            user="bob", action="sudo",
            message="sudo: bob : USER=bob ; COMMAND=/bin/ls")])), 0)

    def test_ss005_eicar_hash(self):
        self.assertEqual(len(findings_for("SS-005", [J(
            action="file_scan", md5="44d88612fea8a8f36de82e1278abb02f")])), 1)

    def test_ss005_unknown_hash_no_fire(self):
        self.assertEqual(len(findings_for("SS-005", [J(
            action="file_scan", md5="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")])), 0)

    def test_ss006_first_seen_ip(self):
        self.assertEqual(len(findings_for("SS-006", [J(
            user="erin", src_ip="1.2.3.4", action="login_failed",
            outcome="failure", first_seen_ip=True,
            message="Failed password for erin")])), 1)

    def test_ss008_new_admin(self):
        self.assertEqual(len(findings_for("SS-008", [J(
            action="user_created",
            message="New user backup_admin created with admin role")])), 1)

    def test_ss009_defender_disabled(self):
        self.assertEqual(len(findings_for("SS-009", [J(
            action="service_stopped",
            message="Windows Defender service stopped")])), 1)

    def test_ss010_encoded_powershell(self):
        self.assertEqual(len(findings_for("SS-010", [J(
            process="powershell.exe", action="powershell",
            message="powershell -EncodedCommand aQBmACAA")])), 1)

    def test_ss010_plain_powershell_no_fire(self):
        self.assertEqual(len(findings_for("SS-010", [J(
            process="powershell.exe", action="powershell",
            message="powershell Get-Process")])), 0)

    def test_ss014_suspicious_port(self):
        self.assertEqual(len(findings_for("SS-014", [J(
            src_ip="10.0.0.9", dst_ip="8.8.8.8", dst_port=4444,
            action="connection")])), 1)

    def test_ss015_mimikatz(self):
        self.assertEqual(len(findings_for("SS-015", [J(
            process="mimikatz.exe", action="process_started",
            message="mimikatz accessing LSASS")])), 1)

    def test_ss016_scheduled_task(self):
        self.assertEqual(len(findings_for("SS-016", [J(
            action="scheduled_task_created",
            message="Scheduled task Updater created")])), 1)

    def test_ss017_web_shell(self):
        self.assertEqual(len(findings_for("SS-017", [J(
            action="http_request",
            message="GET /shell.php?cmd=/bin/sh HTTP/1.1")])), 1)

    def test_ss018_sqli(self):
        self.assertEqual(len(findings_for("SS-018", [J(
            action="http_request",
            message="GET /search?q=' or 1=1 UNION SELECT password FROM users--")])), 1)

    def test_ss018_normal_request_no_fire(self):
        self.assertEqual(len(findings_for("SS-018", [J(
            action="http_request",
            message="GET /search?q=laptop+stand HTTP/1.1")])), 0)

    def test_ss019_xss(self):
        self.assertEqual(len(findings_for("SS-019", [J(
            action="http_request",
            message="GET /c?x=<script>alert(1)</script>")])), 1)

    def test_ss020_off_hours_root(self):
        e = J(user="root", src_ip="10.0.0.2", action="login_success",
              outcome="success", message="Accepted password for root")
        e.ts = datetime(2026, 11, 28, 2, 30, tzinfo=timezone.utc)
        self.assertEqual(len(findings_for("SS-020", [e])), 1)

    def test_ss020_daytime_root_no_fire(self):
        e = J(user="root", src_ip="10.0.0.2", action="login_success",
              outcome="success", message="Accepted password for root")
        e.ts = datetime(2026, 11, 28, 10, 30, tzinfo=timezone.utc)
        self.assertEqual(len(findings_for("SS-020", [e])), 0)

    def test_ss021_flagged_ip(self):
        self.assertEqual(len(findings_for("SS-021", [J(
            user="carol", src_ip="203.0.113.99", action="login_success",
            outcome="success", message="User carol logged in")])), 1)

    def test_ss024_usb(self):
        self.assertEqual(len(findings_for("SS-024", [J(
            action="usb_mounted", message="USB device mounted")])), 1)

    def test_ss025_golden_ticket(self):
        self.assertEqual(len(findings_for("SS-025", [J(
            action="kerberos", ticket_lifetime_hours=24,
            message="Kerberos TGT issued, krbtgt access")])), 1)

    def test_ss026_iam_user(self):
        self.assertEqual(len(findings_for("SS-026", [J(
            action="iam_user_created",
            message="IAM user temp-backup created")])), 1)

    def test_ss027_public_bucket(self):
        self.assertEqual(len(findings_for("SS-027", [J(
            action="bucket_policy_changed",
            message="Bucket policy changed to public read")])), 1)


class TestWindowRules(unittest.TestCase):
    def _failures(self, n, user="alice", ip="203.0.113.7"):
        return [J(i, user=user, src_ip=ip, action="login_failed",
                  outcome="failure", message=f"Failed password for {user}")
                for i in range(n)]

    def test_ss001_five_failures_fire(self):
        self.assertEqual(len(findings_for("SS-001", self._failures(5))), 1)

    def test_ss001_four_failures_no_fire(self):
        self.assertEqual(len(findings_for("SS-001", self._failures(4))), 0)

    def test_ss001_spread_out_no_fire(self):
        events = [J(i * 60, user="alice", src_ip="203.0.113.7",
                    action="login_failed", outcome="failure",
                    message="Failed password for alice") for i in range(5)]
        self.assertEqual(len(findings_for("SS-001", events)), 0)

    def test_ss002_impossible_travel(self):
        events = [
            J(0, user="alice", action="login_success", outcome="success",
              location="Lahore, PK", message="login from Lahore, PK"),
            J(20, user="alice", action="login_success", outcome="success",
              location="London, GB", message="login from London, GB"),
        ]
        self.assertEqual(len(findings_for("SS-002", events)), 1)

    def test_ss002_same_location_no_fire(self):
        events = [
            J(0, user="alice", action="login_success", outcome="success",
              location="Lahore, PK", message="login"),
            J(20, user="alice", action="login_success", outcome="success",
              location="Lahore, PK", message="login"),
        ]
        self.assertEqual(len(findings_for("SS-002", events)), 0)

    def test_ss007_success_after_bruteforce(self):
        events = self._failures(5) + [J(
            6, user="alice", src_ip="203.0.113.7", action="login_success",
            outcome="success", message="Accepted password for alice")]
        self.assertEqual(len(findings_for("SS-007", events)), 1)

    def test_ss011_lateral_movement(self):
        events = [J(i, user="dave", host=h, action="login_success",
                    outcome="success", message="login")
                  for i, h in enumerate(["H1", "H2", "H3"])]
        self.assertEqual(len(findings_for("SS-011", events)), 1)

    def test_ss011_two_hosts_no_fire(self):
        events = [J(i, user="dave", host=h, action="login_success",
                    outcome="success", message="login")
                  for i, h in enumerate(["H1", "H2"])]
        self.assertEqual(len(findings_for("SS-011", events)), 0)

    def test_ss012_port_scan(self):
        events = [J(0, src_ip="198.51.100.23", dst_ip="10.0.0.4",
                    dst_port=1000 + i, action="connection",
                    message="connection") for i in range(22)]
        self.assertEqual(len(findings_for("SS-012", events)), 1)

    def test_ss012_few_ports_no_fire(self):
        events = [J(0, src_ip="198.51.100.23", dst_ip="10.0.0.4",
                    dst_port=1000 + i, action="connection",
                    message="connection") for i in range(5)]
        self.assertEqual(len(findings_for("SS-012", events)), 0)

    def test_ss004_single_huge_transfer(self):
        self.assertEqual(len(findings_for("SS-004", [J(
            user="carol", bytes_out=150 * 1024 * 1024,
            action="file_download", message="download")])), 1)

    def test_ss004_volume_over_hour(self):
        events = [J(i * 5, user="carol", bytes_out=60 * 1024 * 1024,
                    action="file_download", message="download")
                  for i in range(9)]
        self.assertGreaterEqual(len(findings_for("SS-004", events)), 1)

    def test_ss004_small_transfer_no_fire(self):
        self.assertEqual(len(findings_for("SS-004", [J(
            user="carol", bytes_out=1024,
            action="file_download", message="download")])), 0)

    def test_ss013_long_dns_query(self):
        self.assertEqual(len(findings_for("SS-013", [J(
            action="dns_query", query="a" * 70 + ".example.com",
            message="DNS query")])), 1)

    def test_ss013_short_dns_no_fire(self):
        self.assertEqual(len(findings_for("SS-013", [J(
            action="dns_query", query="www.example.com",
            message="DNS query")])), 0)

    def test_ss022_lockouts(self):
        events = [J(i, user="frank", action="account_locked",
                    message="Account locked for user frank") for i in range(3)]
        self.assertEqual(len(findings_for("SS-022", events)), 1)

    def test_ss023_mass_delete(self):
        events = [J(i // 6, user="dave", host="F1", action="file_deleted",
                    message=f"File deleted doc_{i}.docx") for i in range(55)]
        self.assertEqual(len(findings_for("SS-023", events)), 1)

    def test_ss023_few_deletes_no_fire(self):
        events = [J(0, user="dave", host="F1", action="file_deleted",
                    message=f"File deleted doc_{i}.docx") for i in range(10)]
        self.assertEqual(len(findings_for("SS-023", events)), 0)

    def test_ss028_beaconing_regular(self):
        events = [J(i, host="WS-12", src_ip="10.0.0.9", dst_ip="45.67.89.10",
                    dst_port=443, action="connection", message="conn")
                  for i in range(8)]
        self.assertEqual(len(findings_for("SS-028", events)), 1)

    def test_ss028_irregular_no_fire(self):
        gaps = [0, 1, 6, 7, 19, 20, 38, 39]  # irregular minute offsets
        events = [J(m, host="WS-12", src_ip="10.0.0.9", dst_ip="45.67.89.10",
                    dst_port=443, action="connection", message="conn")
                  for m in gaps]
        self.assertEqual(len(findings_for("SS-028", events)), 0)


class TestGroupingScoring(unittest.TestCase):
    def test_grouping_merges_same_rule_entity(self):
        events = [J(i, user="alice", src_ip="203.0.113.7",
                    action="login_failed", outcome="failure",
                    message="Failed password for alice") for i in range(6)]
        result = ss.analyze(events)
        self.assertEqual(result["incidents_total"], 1)
        self.assertEqual(result["incidents"][0]["rule_ids"], ["SS-001"])
        self.assertEqual(result["incidents"][0]["event_count"], 6)

    def test_incident_ids_sequential_and_sorted(self):
        events, _ = ss.load_events(ROOT / "samples" / "mixed.jsonl")
        result = ss.analyze(events)
        ids = [i["id"] for i in result["incidents"]]
        self.assertEqual(ids, [f"INC-{n:04d}" for n in range(1, len(ids) + 1)])
        scores = [i["score"] for i in result["incidents"]]
        self.assertEqual(scores, sorted(scores, reverse=True))

    def test_score_bounds(self):
        self.assertEqual(ss.score_incident("critical", 1), 90)
        self.assertEqual(ss.score_incident("high", 6), 75)
        self.assertLessEqual(ss.score_incident("critical", 500), 100)
        self.assertEqual(ss.score_incident("low", 1), 25)

    def test_min_severity_filter(self):
        events, _ = ss.load_events(ROOT / "samples" / "mixed.jsonl")
        result = ss.analyze(events, min_severity="critical")
        self.assertTrue(all(i["severity"] == "critical"
                            for i in result["incidents"]))
        self.assertGreater(result["incidents_total"], 0)

    def test_mixed_sample_fires_all_rules(self):
        events, _ = ss.load_events(ROOT / "samples" / "mixed.jsonl")
        result = ss.analyze(events)
        fired = {r for i in result["incidents"] for r in i["rule_ids"]}
        self.assertEqual(fired, {r.id for r in ss.RULES})

    def test_benign_sample_clean(self):
        events, _ = ss.load_events(ROOT / "samples" / "benign.jsonl")
        self.assertEqual(ss.analyze(events)["incidents_total"], 0)

    def test_every_incident_has_mitre_and_response(self):
        events, _ = ss.load_events(ROOT / "samples" / "mixed.jsonl")
        for inc in ss.analyze(events)["incidents"]:
            self.assertTrue(inc["tactics"] and inc["techniques"])
            self.assertTrue(inc["techniques"][0].startswith("T"))
            self.assertIn("PENDING HUMAN APPROVAL",
                          inc["response_status"])
            self.assertTrue(inc["recommended_response"])


class TestRuleLibrary(unittest.TestCase):
    def test_rule_count(self):
        self.assertEqual(len(ss.RULES), 28)

    def test_rule_ids_unique_and_numbered(self):
        ids = [r.id for r in ss.RULES]
        self.assertEqual(len(set(ids)), 28)
        self.assertEqual(ids, [f"SS-{n:03d}" for n in range(1, 29)])

    def test_rules_have_valid_metadata(self):
        for rule in ss.RULES:
            self.assertIn(rule.severity, ss.SEVERITY_ORDER, rule.id)
            self.assertTrue(rule.technique.startswith("T"), rule.id)
            self.assertTrue(rule.tactic, rule.id)
            self.assertTrue(rule.description, rule.id)
            self.assertTrue(rule.response, rule.id)
            self.assertIn(rule.kind, ("event", "window"), rule.id)

    def test_rules_listing_mentions_all(self):
        text = ss.list_rules_text()
        for rule in ss.RULES:
            self.assertIn(rule.id, text)
            self.assertIn(rule.name, text)


class TestReports(unittest.TestCase):
    def test_text_report_contains_notices(self):
        events, _ = ss.load_events(ROOT / "samples" / "bruteforce.jsonl")
        text = ss.render_text(ss.analyze(events, source="test"))
        self.assertIn("Authorized use only", text)
        self.assertIn("human approval", text.lower())
        self.assertIn("INC-0001", text)
        self.assertIn("MITRE ATT&CK", text)

    def test_text_report_empty_case(self):
        events, _ = ss.load_events(ROOT / "samples" / "benign.jsonl")
        text = ss.render_text(ss.analyze(events))
        self.assertIn("No incidents found", text)

    def test_json_report_round_trips(self):
        events, _ = ss.load_events(ROOT / "samples" / "bruteforce.jsonl")
        data = json.loads(ss.render_json(ss.analyze(events)))
        self.assertEqual(data["tool"], "SocSeeker")
        self.assertEqual(data["incidents_total"], 2)
        self.assertIn("summary_by_severity", data)


class TestCLI(unittest.TestCase):
    def _run(self, *args, input_text=None):
        return subprocess.run(
            [sys.executable, str(ROOT / "socseeker.py"), *args],
            capture_output=True, text=True, input=input_text, cwd=str(ROOT))

    def test_analyze_text(self):
        r = self._run("analyze", "samples/bruteforce.jsonl")
        self.assertEqual(r.returncode, 0)
        self.assertIn("Brute-force login", r.stdout)

    def test_analyze_json(self):
        r = self._run("analyze", "samples/bruteforce.jsonl", "--format", "json")
        self.assertEqual(r.returncode, 0)
        self.assertEqual(json.loads(r.stdout)["incidents_total"], 2)

    def test_analyze_missing_file(self):
        r = self._run("analyze", "samples/nope.jsonl")
        self.assertEqual(r.returncode, 2)
        self.assertIn("not found", r.stderr)

    def test_analyze_min_severity(self):
        r = self._run("analyze", "samples/mixed.jsonl", "--format", "json",
                      "--min-severity", "critical")
        data = json.loads(r.stdout)
        self.assertTrue(all(i["severity"] == "critical"
                            for i in data["incidents"]))

    def test_analyze_stdin(self):
        r = self._run("analyze", "-", input_text=(
            '{"timestamp": "2026-11-28T10:00:00Z", "user": "a", '
            '"action": "login_success"}\n'))
        self.assertEqual(r.returncode, 0)
        self.assertIn("No incidents found", r.stdout)

    def test_rules_command(self):
        r = self._run("rules")
        self.assertEqual(r.returncode, 0)
        self.assertIn("SS-001", r.stdout)
        self.assertIn("SS-028", r.stdout)

    def test_demo_command(self):
        r = self._run("demo")
        self.assertEqual(r.returncode, 0)
        self.assertIn("Incidents: 28", r.stdout)

    def test_output_file(self):
        with tempfile.TemporaryDirectory() as td:
            out = str(Path(td) / "report.json")
            r = self._run("analyze", "samples/bruteforce.jsonl",
                          "--format", "json", "--output", out)
            self.assertEqual(r.returncode, 0)
            self.assertEqual(json.loads(Path(out).read_text())["incidents_total"], 2)

    def test_version(self):
        r = self._run("--version")
        self.assertEqual(r.returncode, 0)
        self.assertIn("SocSeeker 1.0.0", r.stdout)


if __name__ == "__main__":
    unittest.main()
