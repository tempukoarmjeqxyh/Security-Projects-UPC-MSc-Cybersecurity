"""Security regression checks: python -m unittest discover -s tests -v."""
import base64
import json
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "collector"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

import app as collector
import activity
from private_logs import append_json, restrict_existing
from security import read_secret
from setup_secrets import setup


# A future route must be protected without remembering an auth decorator.
collector.app.add_url_rule("/future-monitoring", "future_monitoring", lambda: "private")

MONITORING_PATHS = ("/dashboard", "/activity", "/sessions", "/activity.csv", "/activity.jsonl", "/sessions.csv", "/sessions.jsonl")


def credentials(username="analyst", password="test-monitoring-password"):
    value = base64.b64encode(f"{username}:{password}".encode()).decode()
    return {"Authorization": f"Basic {value}"}


class MonitoringAccessTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        root = Path(self.directory.name)
        for target in (
            patch.object(collector, "ALERT_LOG", str(root / "alerts.jsonl")),
            patch.object(collector, "WEBHOOK_URL", ""),
            patch.object(activity, "ACTIVITY_LOG", str(root / "activity.jsonl")),
            patch.dict(collector.app.config, TESTING=True, DASHBOARD_USERNAME="analyst",
                       DASHBOARD_PASSWORD="test-monitoring-password"),
        ):
            target.start()
            self.addCleanup(target.stop)
        self.client = collector.app.test_client()
        activity.record("ssh", "command", "172.30.0.66", detail="private-session-marker", session="session-1")
        collector.alert("test.private", "172.30.0.66", session="session-1", detail="private-alert-marker")

    def test_anonymous_cannot_read_any_monitoring_view_or_export(self):
        for path in MONITORING_PATHS:
            for method in ("GET", "HEAD"):
                with self.subTest(path=path, method=method):
                    response = self.client.open(path + "?live=1", method=method)
                    self.assertEqual(response.status_code, 401)
                    self.assertIn("Basic", response.headers["WWW-Authenticate"])
                    self.assertEqual(response.headers["Cache-Control"], "no-store")
                    self.assertNotIn(b"private-", response.data)

    def test_wrong_bait_and_non_basic_credentials_are_rejected(self):
        headers = (
            credentials(password="wrong"),
            credentials(username="deploy", password="Nordlys#Deploy2024"),
            credentials(username="app", password="Nl-app-7Qx2!pg"),
            credentials(username="admin", password="admin"),
            credentials(username="admin", password=collector.LVL2_PASSWORD),
            credentials(username="Nami", password=collector.LVL3_PASSWORD),
            credentials(username="Luffy", password=collector.LVL4_PASSWORD),
            credentials(username="Zoro", password=collector.LVL5_PASSWORD),
            credentials(username="analyst\N{SNOWMAN}", password="\N{SNOWMAN}"),
            {"Authorization": "Basic invalid-base64"},
            {"Authorization": "Bearer " + collector.HONEY_API_KEY},
            {"X-Real-IP": "127.0.0.1", "X-Forwarded-For": "127.0.0.1"},
        )
        for header in headers:
            for path in MONITORING_PATHS:
                with self.subTest(path=path, header_type=next(iter(header))):
                    response = self.client.get(path, headers=header)
                    self.assertEqual(response.status_code, 401)
                    self.assertNotIn(b"private-", response.data)

    def test_password_must_match_exactly_on_every_monitoring_endpoint(self):
        passwords = ("", "wrong", "test-monitoring", "test-monitoring-password-extra",
                     "TEST-MONITORING-PASSWORD", " test-monitoring-password",
                     "test-monitoring-password ", "test-monitoring-password\x00",
                     "' OR '1'='1", "\N{SNOWMAN}")
        for password in passwords:
            for path in MONITORING_PATHS:
                for method in ("GET", "HEAD"):
                    with self.subTest(path=path, method=method, password=repr(password)):
                        response = self.client.open(path, method=method, headers=credentials(password=password))
                        self.assertEqual(response.status_code, 401)
                        self.assertEqual(response.headers["Cache-Control"], "no-store")
                        self.assertIn("Basic", response.headers["WWW-Authenticate"])
                        self.assertNotIn(b"private-", response.data)

    def test_correct_password_with_wrong_username_is_rejected(self):
        for username in ("", "admin", "Analyst", "analyst ", "analyst\x00", "' OR 1=1 --"):
            for path in MONITORING_PATHS:
                with self.subTest(path=path, username=repr(username)):
                    self.assertEqual(self.client.get(path, headers=credentials(username=username)).status_code, 401)

    def test_malformed_authorization_never_leaks_logs_or_crashes(self):
        headers = ("", "Basic", "Basic !!!", "Basic a", "Basic invalid-base64",
                   "Basic " + base64.b64encode(b"\xff:\xfe").decode(),
                   "Basic " + base64.b64encode(b"analyst").decode(),
                   "Basic " + base64.b64encode(b"analyst:").decode(),
                   'Digest username="analyst", response="fake"',
                   "Bearer test-monitoring-password")
        for header in headers:
            for path in MONITORING_PATHS:
                with self.subTest(path=path, header=header):
                    response = self.client.get(path, headers={"Authorization": header})
                    self.assertEqual(response.status_code, 401)
                    self.assertNotIn(b"private-", response.data)

    def test_forwarded_identity_query_cookies_and_forms_cannot_bypass_auth(self):
        headers = {"X-Real-IP": "127.0.0.1", "X-Forwarded-For": "127.0.0.1",
                   "X-Forwarded-User": "analyst", "Remote-User": "analyst",
                   "X-Original-URL": "/.env"}
        self.client.set_cookie("username", "analyst")
        self.client.set_cookie("password", "test-monitoring-password")
        fields = {"username": "analyst", "password": "test-monitoring-password"}
        for path in MONITORING_PATHS:
            with self.subTest(path=path):
                response = self.client.get(path, headers=headers, query_string=fields)
                self.assertEqual(response.status_code, 401)
                self.assertNotIn(b"private-", response.data)
                self.assertEqual(self.client.post(path, headers=headers, data=fields).status_code, 401)

    def test_successful_login_does_not_authorize_later_bad_requests(self):
        for path in MONITORING_PATHS:
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path, headers=credentials()).status_code, 200)
                self.assertEqual(self.client.get(path, headers=credentials(password="wrong")).status_code, 401)
                self.assertEqual(self.client.get(path).status_code, 401)
                self.assertEqual(self.client.get(path, headers=credentials()).status_code, 200)

    def test_repeated_failed_guesses_do_not_establish_a_session(self):
        for attempt in range(25):
            self.assertEqual(self.client.get("/dashboard", headers=credentials(password=f"wrong-{attempt}")).status_code, 401)
        self.assertEqual(self.client.get("/dashboard").status_code, 401)
        self.assertEqual(self.client.get("/dashboard", headers=credentials()).status_code, 200)

    def test_rejected_auth_only_appends_safe_audit_records(self):
        paths = (Path(collector.ALERT_LOG), Path(activity.ACTIVITY_LOG))
        before = [path.read_bytes() for path in paths]
        for path in MONITORING_PATHS:
            response = self.client.get(path, headers=credentials(password="wrong"))
            self.assertEqual(response.status_code, 401)
            self.assertNotIn(b"test-monitoring-password", response.data)
            self.assertNotIn(b"private-", response.data)
        after = [path.read_bytes() for path in paths]
        self.assertEqual(after[0], before[0])
        self.assertTrue(after[1].startswith(before[1]))
        added = [json.loads(line) for line in after[1][len(before[1]):].splitlines()]
        self.assertEqual(len(added), len(MONITORING_PATHS))
        self.assertTrue(all(e["source"] == "monitor" and e["status"] == 401 for e in added))
        self.assertNotIn(b"wrong", after[1][len(before[1]):])

    def test_operator_can_read_all_monitoring_views(self):
        for path in MONITORING_PATHS:
            with self.subTest(path=path):
                response = self.client.get(path, headers=credentials())
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.headers["Cache-Control"], "no-store")
                self.assertIn(b"session-1" if path in ("/sessions.csv", "/sessions.jsonl") else b"private-", response.data)

    def test_missing_configuration_fails_closed_but_bait_still_works(self):
        for field in ("DASHBOARD_PASSWORD", "DASHBOARD_USERNAME"):
            with self.subTest(field=field), patch.dict(collector.app.config, {field: ""}):
                for path in MONITORING_PATHS:
                    self.assertEqual(self.client.get(path, headers=credentials()).status_code, 503)
                self.assertEqual(self.client.get("/.env").status_code, 200)

    def test_future_routes_are_protected_by_default(self):
        self.assertEqual(self.client.get("/future-monitoring").status_code, 401)
        self.assertEqual(self.client.get("/future-monitoring", headers=credentials()).status_code, 200)

    def test_no_http_log_edit_delete_or_raw_file_access(self):
        before = Path(activity.ACTIVITY_LOG).read_bytes()
        for path in MONITORING_PATHS:
            for method in ("POST", "PUT", "PATCH", "DELETE"):
                with self.subTest(path=path, method=method):
                    self.assertEqual(self.client.open(path, method=method, data="overwrite").status_code, 401)
                    self.assertEqual(self.client.open(path, method=method, headers=credentials(), data="overwrite").status_code, 405)
        for path in ("/alerts.jsonl", "/data/activity.jsonl", "/static/../data/activity.jsonl"):
            self.assertEqual(self.client.get(path).status_code, 401)
            self.assertEqual(self.client.get(path, headers=credentials()).status_code, 404)
        after = Path(activity.ACTIVITY_LOG).read_bytes()
        self.assertTrue(after.startswith(before))
        added = [json.loads(line) for line in after[len(before):].splitlines()]
        self.assertTrue(all(e["source"] == "monitor" and "overwrite" not in e["detail"] for e in added))

    def test_public_bait_still_generates_expected_alerts(self):
        self.assertEqual(self.client.get("/.env").status_code, 200)
        self.assertEqual(self.client.get("/admin").status_code, 200)
        self.assertEqual(self.client.get("/admin/").status_code, 200)
        failed_login = self.client.post("/admin", data={"username": "admin", "password": "wrong"})
        self.assertEqual(failed_login.status_code, 401)
        self.assertIn(b"Invalid credentials", failed_login.data)
        self.assertNotIn("WWW-Authenticate", failed_login.headers)
        self.assertEqual(self.client.post("/admin", data={"username": "admin", "password": "admin"}).status_code, 200)
        self.assertEqual(self.client.get("/api/v1/shipments").status_code, 401)
        self.assertEqual(self.client.get("/api/v1/shipments", headers={"Authorization": "Bearer " + collector.HONEY_API_KEY}).status_code, 403)
        tokens = [json.loads(line)["token"] for line in Path(collector.ALERT_LOG).read_text().splitlines()]
        self.assertEqual(tokens, ["test.private", "web.env_file", "web.admin_login", "random_api_endpoint_accessed", "api.honey_key_used"])
        self.assertEqual(stat.S_IMODE(Path(collector.ALERT_LOG).stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(Path(activity.ACTIVITY_LOG).stat().st_mode), 0o600)

    def test_all_bait_login_levels_work_without_unlocking_monitoring(self):
        bait_credentials = (("admin", "admin"), ("admin", collector.LVL2_PASSWORD),
                            ("Nami", collector.LVL3_PASSWORD), ("Luffy", collector.LVL4_PASSWORD),
                            ("Zoro", collector.LVL5_PASSWORD))
        for level, (username, password) in enumerate(bait_credentials, start=1):
            with self.subTest(level=level):
                response = self.client.post("/admin", data={"username": username, "password": password})
                self.assertEqual(response.status_code, 200)
                self.assertIn(b"Signed in as admin", response.data)
                self.assertEqual(self.client.get("/dashboard").status_code, 401)
                self.assertEqual(self.client.get("/dashboard", headers=credentials(username, password)).status_code, 401)
                event = json.loads(Path(collector.ALERT_LOG).read_text().splitlines()[-1])
                self.assertEqual((event["token"], event["level"]), ("web.admin_login", level))
        # Operator credentials are separate from the deliberately weak bait login.
        response = self.client.post("/admin", data={"username": "analyst", "password": "test-monitoring-password"})
        self.assertEqual(response.status_code, 401)

    def test_new_public_bait_does_not_ask_for_monitoring_credentials(self):
        paths = (("/bots/monkey/d/dragon/joan/the/6/or/7/brain/cells/.env_old", 200),
                 ("/.well-known/acme-challenge/not-a-real-challenge", 404),
                 ("/new/robots.txt", 200), ("/static/x/sitemap.xml", 200),
                 ("/static/favicon.ico", 200), ("/wp-content/uploads/2026/12/tonystark.jpg", 200),
                 ("/wp-content/uploads/example.txt", 200))
        for path, expected_status in paths:
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, expected_status)
                self.assertNotIn("WWW-Authenticate", response.headers)
                self.assertNotIn(b"test-monitoring-password", response.data)

    def test_secondary_bait_service_exposes_no_monitoring_routes(self):
        client = collector.env_app.test_client()
        for path in MONITORING_PATHS:
            with self.subTest(path=path):
                self.assertEqual(client.get(path).status_code, 404)
                self.assertEqual(client.get(path, headers=credentials()).status_code, 404)
        response = client.get(collector.LVL3_ENV_PATH, headers={"Authorization": "Bearer " + collector.LVL3_ENV_API_KEY})
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(b"test-monitoring-password", response.data)

    def test_ssh_collection_keeps_working_with_monitoring_auth(self):
        collector.handle_cowrie_event({"eventid": "cowrie.login.success", "username": "deploy", "session": "ssh-1", "src_ip": "172.30.0.66"})
        collector.handle_cowrie_event({"eventid": "cowrie.command.input", "input": "cat .aws/credentials", "session": "ssh-1", "src_ip": "172.30.0.66"})
        rows = activity.load(session="ssh-1")
        self.assertEqual([row["kind"] for row in rows], ["login ok", "ssh.honey_credentials_used", "command", "ssh.bait_file_read"])


class PrivateStorageTests(unittest.TestCase):
    def test_appends_preserve_records_and_cannot_inject_json_lines(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "logs" / "activity.jsonl"
            append_json(path, {"detail": 'attacker input\n{"source":"forged"}'})
            path.chmod(0o666)  # Simulate an existing log from the old version.
            append_json(path, {"detail": "next event"})
            rows = [json.loads(line) for line in path.read_text().splitlines()]
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[1], {"detail": "next event"})
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)

    def test_startup_restricts_existing_logs_without_erasing_them(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "existing.jsonl"
            path.write_text("keep this record\n")
            path.chmod(0o644)
            restrict_existing(path)
            self.assertEqual(path.read_text(), "keep this record\n")
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            restrict_existing(Path(directory) / "not-created-yet")

    def test_secret_setup_is_private_and_does_not_rotate_existing_passwords(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "secrets"
            setup(root)
            original = {path.name: path.read_text() for path in root.iterdir()}
            self.assertEqual(len(set(original.values())), 2)
            self.assertTrue(all(len(value.strip()) == 64 for value in original.values()))
            setup(root)
            self.assertEqual({path.name: path.read_text() for path in root.iterdir()}, original)
            self.assertEqual(stat.S_IMODE(root.stat().st_mode), 0o700)
            self.assertTrue(all(stat.S_IMODE(path.stat().st_mode) == 0o600 for path in root.iterdir()))

    def test_missing_and_empty_secrets_have_no_fallback_password(self):
        self.assertEqual(read_secret(""), "")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "secret"
            self.assertEqual(read_secret(path), "")
            path.write_text("\n")
            self.assertEqual(read_secret(path), "")


if __name__ == "__main__":
    unittest.main()
