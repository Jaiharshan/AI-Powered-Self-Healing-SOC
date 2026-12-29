import os
import tempfile
import unittest

# Use a throwaway database; this must be set before the app is imported.
_tmp = tempfile.TemporaryDirectory()
os.environ["SOC_DB_URL"] = "sqlite:///" + os.path.join(_tmp.name, "test.db")

from soc.api import app  # noqa: E402
from soc.db import Alert, BlockedIP, SessionLocal, engine  # noqa: E402

FLOW = {"src_ip": "10.0.0.5", "dst_ip": "192.168.1.10", "src_port": 1234, "dst_port": 80}
EVIL = {"Origin": "http://evil.example"}


def tearDownModule():
    engine.dispose()
    _tmp.cleanup()


class ApiTests(unittest.TestCase):
    def setUp(self):
        with SessionLocal() as session:
            session.query(Alert).delete()
            session.query(BlockedIP).delete()
            session.commit()
        self.client = app.test_client()

    def alerts(self):
        return self.client.get("/alerts").get_json()

    def test_ingest_and_pages(self):
        self.assertEqual(self.client.post("/ingest_flow", json=FLOW).status_code, 200)
        self.assertEqual(self.alerts()[0]["src_ip"], "10.0.0.5")
        for path in ("/", "/export_alerts", "/blocked_ips"):
            self.assertEqual(self.client.get(path).status_code, 200, path)

    def test_bad_flows_are_rejected_and_not_stored(self):
        bad = [
            [],
            {**FLOW, "src_ip": "=HYPERLINK(1)"},
            {**FLOW, "src_ip": ["x"]},
            {**FLOW, "src_port": "abc"},
            {**FLOW, "dst_port": 70000},
            {**FLOW, "dst_port": {"a": 1}},
            {**FLOW, "protocol": "<script>"},
            {**FLOW, "Destination Port": "abc"},
            {**FLOW, "Destination Port": 10**400},
        ]
        for flow in bad:
            with self.subTest(flow=str(flow)[:60]):
                self.assertEqual(self.client.post("/ingest_flow", json=flow).status_code, 400)
        self.assertEqual(self.alerts(), [])

    def test_other_websites_cannot_change_data(self):
        self.client.post("/ingest_flow", json=FLOW)
        for path in ("/reset_db", "/self_heal", "/test_ingest", "/ingest_flow", "/feedback/1"):
            with self.subTest(path=path):
                self.assertEqual(self.client.post(path, json=FLOW, headers=EVIL).status_code, 403)
        fetch_site = {"Sec-Fetch-Site": "cross-site"}
        self.assertEqual(self.client.post("/reset_db", headers=fetch_site).status_code, 403)
        self.assertEqual(self.client.get("/test_ingest").status_code, 405)
        self.assertEqual(len(self.alerts()), 1)

    def test_own_page_can_change_data(self):
        self.client.post("/ingest_flow", json=FLOW)
        response = self.client.post("/reset_db", headers={"Origin": "http://localhost"})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.alerts(), [])

    def test_unknown_host_is_refused(self):
        self.assertEqual(self.client.get("/", headers={"Host": "evil.example"}).status_code, 400)
        self.assertEqual(self.client.get("/", headers={"Host": "127.0.0.1:5000"}).status_code, 200)

    def test_plain_text_body_is_refused(self):
        response = self.client.post("/ingest_flow", data="{}", content_type="text/plain")
        self.assertEqual(response.status_code, 415)

    def test_export_neutralises_formulas_in_old_rows(self):
        with SessionLocal() as session:
            session.add(Alert(src_ip="=1+1", dst_ip="1.1.1.1", protocol="@x", probability=0.1))
            session.commit()
        row = self.client.get("/export_alerts").text.splitlines()[1].split(",")
        self.assertEqual((row[2], row[6]), ("'=1+1", "'@x"))

    def test_repeat_offender_is_blocked(self):
        for _ in range(3):
            alert_id = self.client.post("/ingest_flow", json=FLOW).get_json()["alert_id"]
            self.assertEqual(self.client.post(f"/feedback/{alert_id}", json={"label": "TP"}).status_code, 200)
        self.client.post("/self_heal")
        self.assertEqual([b["ip"] for b in self.client.get("/blocked_ips").get_json()], ["10.0.0.5"])

    def test_feedback_rejects_bad_labels(self):
        for body in ({"label": "maybe"}, ["TP"]):
            self.assertEqual(self.client.post("/feedback/1", json=body).status_code, 400)

    def test_security_headers(self):
        headers = self.client.get("/").headers
        self.assertIn("default-src 'none'", headers["Content-Security-Policy"])
        self.assertEqual(headers["X-Frame-Options"], "DENY")


if __name__ == "__main__":
    unittest.main()
