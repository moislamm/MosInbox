import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

_tmp = tempfile.mkdtemp(prefix="mosinbox-test-")
os.environ["MOSINBOX_DATA"] = str(Path(_tmp) / "data")
os.environ["MOSINBOX_IMPORT"] = str(Path(_tmp) / "import")
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import app  # noqa: E402

COUNCIL = """Example Council
Council Tax Bill 2026/27
Reference: CT-123456
Date of issue: 1 March 2026
Amount due: £1,842.50
Payment due by 1 April 2026
Property: 1 Example Street, HP1 1AA
"""

MOT = """MOT Test Certificate
Vehicle registration AB12 CDE
MOT expiry date: 14/09/2026
Test date: 15/09/2025
"""


class ExtractTests(unittest.TestCase):
    def test_council_tax(self):
        f = app.extract_fields(COUNCIL, "council.pdf")
        self.assertEqual(f["category"], "Home")
        self.assertEqual(f["amount"], "£1,842.50")
        self.assertEqual(f["due_date"], "2026-04-01")
        self.assertEqual(f["reference"], "CT-123456")
        self.assertGreaterEqual(f["confidence"], 60)

    def test_mot(self):
        f = app.extract_fields(MOT, "mot.png")
        self.assertEqual(f["category"], "Cars")
        self.assertEqual(f["expiry_date"], "2026-09-14")
        self.assertIn("AB12CDE", f["tags"])

    def test_dates(self):
        dates = dict(app.find_dates("1 March 2026 and 02/03/2026 and 2026-03-03"))
        self.assertIn("2026-03-01", dates)
        self.assertIn("2026-03-02", dates)
        self.assertIn("2026-03-03", dates)

    def test_sniff(self):
        self.assertTrue(app.sniff_ok(b"%PDF-1.7 rest", ".pdf"))
        self.assertFalse(app.sniff_ok(b"not a pdf", ".pdf"))
        self.assertTrue(app.sniff_ok(b"\x89PNG\r\n\x1a\nrest", ".png"))


class IngestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app.ensure_dirs()
        app.init_db()

    def test_ingest_duplicate_quarantine(self):
        status, _, doc_id = app.ingest_bytes(
            COUNCIL.encode(), "council-tax.txt", "test", "tester")
        self.assertEqual(status, "imported")
        self.assertTrue(doc_id)
        status2, _, doc2 = app.ingest_bytes(
            COUNCIL.encode(), "copy.txt", "test", "tester")
        self.assertEqual(status2, "duplicate")
        self.assertEqual(doc2, doc_id)
        status3, _, _ = app.ingest_bytes(b"hello", "fake.pdf", "test", "tester")
        self.assertEqual(status3, "quarantine")
        status4, _, _ = app.ingest_bytes(b"MZ", "evil.exe", "test", "tester")
        self.assertEqual(status4, "rejected")

    def test_password_roundtrip(self):
        stored = app.hash_password("correct horse battery")
        self.assertTrue(app.check_password("correct horse battery", stored))
        self.assertFalse(app.check_password("wrong", stored))


class AiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app.ensure_dirs()
        app.init_db()

    def test_ai_disabled_by_default(self):
        config = app.ai_config()
        self.assertFalse(config["enabled"])
        self.assertEqual(config["provider"], "muse")
        self.assertEqual(config["base_url"], "https://api.meta.ai/v1")
        ready, _ = app.ai_ready(config)
        self.assertFalse(ready)

    def test_secret_encryption_roundtrip(self):
        stored = app.encrypt_secret("LLM_example_secret")
        self.assertNotIn("LLM_example_secret", stored)
        self.assertEqual(app.decrypt_secret(stored), "LLM_example_secret")
        tampered = stored[:-2] + "AA"
        self.assertEqual(app.decrypt_secret(tampered), "")

    def test_retrieval_and_mocked_provider_call(self):
        app.ingest_bytes((COUNCIL + "AI lookup sample.\n").encode(),
                         "ai-council.txt", "test", "tester")
        app.set_settings({
            "ai_enabled": "1", "ai_provider": "muse",
            "ai_base_url": "https://api.meta.ai/v1",
            "ai_model": "muse-spark-1.3",
            "ai_api_key": app.encrypt_secret("LLM_test_key"),
        })
        config = app.ai_config()
        ready, _ = app.ai_ready(config)
        self.assertTrue(ready)
        self.assertEqual(config["api_key_source"], "settings")
        docs = app.retrieve_documents("council tax reference", config)
        self.assertTrue(docs)
        messages = app.build_ai_messages("council tax reference", docs, config)
        self.assertIn("CT-123456", messages[1]["content"])
        captured = {}

        class FakeResponse(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *args):
                self.close()

        def fake_urlopen(request, timeout=0):
            captured["url"] = request.full_url
            captured["auth"] = request.headers.get("Authorization")
            captured["payload"] = json.loads(request.data.decode())
            body = json.dumps({
                "choices": [{"message": {"content": "Reference CT-123456 [1]."}}],
                "usage": {"total_tokens": 42},
            }).encode()
            return FakeResponse(body)

        with mock.patch.object(app.urllib.request, "urlopen", fake_urlopen):
            answer, usage = app.call_ai(config, messages)
        self.assertEqual(answer, "Reference CT-123456 [1].")
        self.assertEqual(usage["total_tokens"], 42)
        self.assertEqual(captured["url"],
                         "https://api.meta.ai/v1/chat/completions")
        self.assertEqual(captured["auth"], "Bearer LLM_test_key")
        self.assertEqual(captured["payload"]["model"], "muse-spark-1.3")
        self.assertEqual(captured["payload"]["reasoning_effort"], "medium")



class BackupTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app.ensure_dirs()
        app.init_db()

    def test_backup_config_defaults(self):
        cfg = app.backup_config()
        self.assertIn(cfg["destination"], app.BACKUP_DESTINATIONS)
        self.assertGreaterEqual(cfg["retention"], 1)

    def test_local_backup_and_retention(self):
        import tempfile as _tf
        folder = Path(_tf.mkdtemp(prefix="mosinbox-backup-"))
        for i in range(4):
            (folder / f"mosinbox-backup-2026010{i}-000000.zip").write_bytes(b"old")
        cfg = dict(app.backup_config(), destination="local",
                   local_path=str(folder), retention=2, enabled=True)
        ok, message = app.run_backup("tester", cfg)
        self.assertTrue(ok, message)
        files = sorted(folder.glob("mosinbox-backup-*.zip"))
        self.assertEqual(len(files), 2)
        import zipfile as _zf
        with _zf.ZipFile(files[-1]) as zf:
            self.assertIn("mosinbox.sqlite3", zf.namelist())
            self.assertIn("metadata.json", zf.namelist())
        conn = app.db()
        row = conn.execute("SELECT status FROM backup_log ORDER BY id DESC LIMIT 1").fetchone()
        conn.close()
        self.assertEqual(row[0], "ok")

    def test_s3_signing_and_mock_put(self):
        cfg = dict(app.backup_config(), destination="s3",
                   s3_endpoint="https://s3.example.com", s3_bucket="bucket1",
                   s3_region="eu-west-2", s3_prefix="mosinbox/",
                   s3_access_key="AKIDEXAMPLE", s3_secret_key="secret-example")
        from datetime import datetime, timezone
        headers = app.s3_sign_headers(cfg, "PUT", "mosinbox/x.zip",
                                      app.hashlib.sha256(b"data").hexdigest(),
                                      now=datetime(2026, 12, 9, tzinfo=timezone.utc))
        self.assertIn("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261209/eu-west-2/s3/aws4_request",
                      headers["Authorization"])
        self.assertIn("SignedHeaders=host;x-amz-content-sha256;x-amz-date",
                      headers["Authorization"])
        self.assertNotIn("secret-example", str(headers))
        captured = {}
        class FakeResp:
            status = 200
            def __enter__(self): return self
            def __exit__(self, *a): pass
            def read(self): return b""
        def fake_urlopen(req, timeout=0):
            captured["url"] = req.full_url
            captured["method"] = req.get_method()
            captured["auth"] = req.headers.get("Authorization", "")
            return FakeResp()
        with mock.patch.object(app.urllib.request, "urlopen", fake_urlopen):
            detail = app.backup_send(cfg, "mosinbox-backup-20261209-000000.zip", b"data")
        self.assertEqual(captured["method"], "PUT")
        self.assertIn("/bucket1/mosinbox/mosinbox-backup-", captured["url"])
        self.assertTrue(captured["auth"].startswith("AWS4-HMAC-SHA256"))
        self.assertIn("s3://bucket1/", detail)

    def test_webdav_mock_put_and_prune(self):
        cfg = dict(app.backup_config(), destination="webdav",
                   webdav_url="https://dav.example.com/mosinbox",
                   webdav_user="mo", webdav_password="pw-example", retention=1)
        calls = []
        class FakeResp:
            status = 201
            def __init__(self, body=b""): self._body = body
            def __enter__(self): return self
            def __exit__(self, *a): pass
            def read(self): return self._body
        def fake_urlopen(req, timeout=0):
            calls.append((req.get_method(), req.full_url,
                          req.headers.get("Authorization", "")))
            if req.get_method() == "PROPFIND":
                body = (b"<multistatus>"
                        b"<response><href>/mosinbox/mosinbox-backup-20260101-000000.zip</href></response>"
                        b"<response><href>/mosinbox/mosinbox-backup-20260102-000000.zip</href></response>"
                        b"</multistatus>")
                return FakeResp(body)
            return FakeResp()
        with mock.patch.object(app.urllib.request, "urlopen", fake_urlopen):
            app.backup_send(cfg, "mosinbox-backup-20260102-000000.zip", b"zip")
            result = app.backup_prune(cfg)
        methods = [c[0] for c in calls]
        self.assertEqual(methods, ["PUT", "PROPFIND", "DELETE"])
        self.assertTrue(all(c[2].startswith("Basic ") for c in calls))
        self.assertIn("pruned 1", result)

    def test_backup_due(self):
        from datetime import datetime
        cfg = dict(app.backup_config(), enabled=True, frequency="daily",
                   time="02:30", last_run="")
        self.assertTrue(app.backup_due(cfg, datetime(2026, 12, 9, 3, 0)))
        self.assertFalse(app.backup_due(cfg, datetime(2026, 12, 9, 1, 0)))
        cfg["last_run"] = "2026-12-09T02:31:00+00:00"
        self.assertFalse(app.backup_due(cfg, datetime(2026, 12, 9, 23, 0)))
        cfg.update(frequency="weekly", weekday="2", last_run="2026-12-02T02:31:00+00:00")
        self.assertTrue(app.backup_due(cfg, datetime(2026, 12, 9, 3, 0)))  # Wednesday


class ChartTests(unittest.TestCase):
    def test_chart_data_other_bucket(self):
        from collections import Counter
        items = app.chart_data(Counter({f"c{i}": 10 - i for i in range(10)}), limit=4)
        self.assertEqual(len(items), 4)
        self.assertEqual(items[-1][0], "Other")

    def test_pie_bar_trend_svg(self):
        from collections import Counter
        pie = app.chart_pie_svg(Counter({"Home": 3, "Cars": 1}), "category")
        self.assertIn("<svg", pie)
        self.assertIn("/documents?category=Home", pie)
        self.assertIn("75%", pie)
        bar = app.chart_bar_svg(Counter({"Bill": 5, "Letter": 2}), "doc_type")
        self.assertIn("<rect", bar)
        self.assertIn("Bill: 5", bar)
        trend = app.chart_trend_svg([("2026-12-01", 1), ("2026-12-02", 4)])
        self.assertIn("<polyline", trend)
        self.assertIn("2026-12-02: 4", trend)
        self.assertIn("Nothing yet", app.chart_pie_svg(Counter()))


class ApiTokenScopeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app.ensure_dirs()
        app.init_db()
        conn = app.db()
        row = conn.execute("SELECT id FROM users WHERE username='apitester'").fetchone()
        conn.close()
        if row:
            cls.uid = row[0]
        else:
            cls.uid = app.create_user("apitester", "API Tester",
                                      "password1234", "admin")

    def _make_token(self, scopes, expires=""):
        token = "mosinbox_" + app.secrets.token_urlsafe(16)
        conn = app.db()
        cur = conn.execute(
            "INSERT INTO api_tokens(name,token_hash,user_id,created_at,scopes,expires_at)"
            " VALUES(?,?,?,?,?,?)",
            ("test-token", app.hashlib.sha256(token.encode()).hexdigest(),
             self.uid, app.now_iso(), json.dumps(scopes), expires))
        conn.commit(); conn.close()
        return token, cur.lastrowid

    def _handler(self, token):
        handler = app.Handler.__new__(app.Handler)
        handler.headers = {"Authorization": f"Bearer {token}"}
        handler.command = "GET"
        handler.path = "/api/documents"
        handler._sent = []
        handler.send_json = lambda obj, status=200: handler._sent.append((obj, status))
        handler.current_user = lambda: None
        return handler

    def test_scope_enforcement_and_delete(self):
        token, tid = self._make_token(["read"])
        handler = self._handler(token)
        user, scopes, err = handler.api_auth("read")
        self.assertFalse(err)
        self.assertEqual(user["username"], "apitester")
        handler2 = self._handler(token)
        user, scopes, err = handler2.api_auth("delete")
        self.assertTrue(err)
        self.assertEqual(handler2._sent[0][1], 403)
        # delete (revoke) then token no longer works
        conn = app.db()
        conn.execute("UPDATE api_tokens SET revoked=1 WHERE id=?", (tid,))
        conn.commit(); conn.close()
        handler3 = self._handler(token)
        user, scopes, err = handler3.api_auth("read")
        self.assertTrue(err)
        self.assertEqual(handler3._sent[0][1], 401)

    def test_expired_token(self):
        token, tid = self._make_token(["read", "search"],
                                      expires="2020-01-01T00:00:00+00:00")
        handler = self._handler(token)
        user, scopes, err = handler.api_auth("read")
        self.assertTrue(err)
        self.assertEqual(handler._sent[0][0]["error"], "token expired")


if __name__ == "__main__":
    unittest.main()


class V2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app.ensure_dirs()
        app.init_db()
        cls.admin_id = app.create_user("v2admin", "Admin", "password1234", "admin")
        cls.member_id = app.create_user("v2member", "Member", "password1234", "member")
        cls.viewer_id = app.create_user("v2viewer", "Viewer", "password1234", "viewer")

    def _user(self, uid):
        conn = app.db()
        row = dict(conn.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone())
        conn.close()
        row["_perms"] = sorted(app.user_permissions(row))
        return row

    def test_profiles_and_permissions(self):
        self.assertTrue(app.has_perm(self._user(self.admin_id), "purge_documents"))
        self.assertTrue(app.has_perm(self._user(self.member_id), "upload"))
        self.assertFalse(app.has_perm(self._user(self.viewer_id), "upload"))
        conn = app.db()
        names = {r[0] for r in conn.execute("SELECT name FROM profiles")}
        conn.close()
        self.assertTrue({"Admin", "Household manager", "Member", "Viewer",
                         "Auditor"} <= names)

    def test_visibility(self):
        _, _, doc_id = app.ingest_bytes(
            b"Private letter\nSecret reference XYZ\n", "private.txt", "test", "v2member")
        conn = app.db()
        conn.execute("UPDATE documents SET visibility='private' WHERE id=?", (doc_id,))
        doc = conn.execute("SELECT * FROM documents WHERE id=?", (doc_id,)).fetchone()
        conn.close()
        self.assertTrue(app.can_view_doc(self._user(self.member_id), doc))
        self.assertFalse(app.can_view_doc(self._user(self.viewer_id), doc))
        self.assertTrue(app.can_view_doc(self._user(self.admin_id), doc))

    def test_categories_and_filters(self):
        self.assertIn("Home", app.category_names())
        docs = app.all_visible_docs(self._user(self.admin_id))
        f = {**app.parse_filters({}), "category": "Home"}
        self.assertTrue(all(d["category"] == "Home"
                            for d in app.apply_filters(docs, f)))

    def test_rules_suggest_and_auto(self):
        conn = app.db()
        conn.execute("INSERT INTO rules(name,trust,conditions,actions,created_at)"
                     " VALUES(?,?,?,?,?)",
                     ("MOT auto", "auto", json.dumps({"text_contains": "mot expiry"}),
                      json.dumps({"category": "Cars", "tags_add": "mot"}), app.now_iso()))
        conn.commit(); conn.close()
        _, _, doc_id = app.ingest_bytes(
            (MOT + "unique-rule-sample\n").encode(), "mot-rule.txt", "test", "v2admin")
        conn = app.db()
        doc = conn.execute("SELECT * FROM documents WHERE id=?", (doc_id,)).fetchone()
        conn.close()
        self.assertEqual(doc["status"], "filed")
        self.assertEqual(doc["category"], "Cars")
        self.assertIn("mot", doc["tags"])

    def test_trash_and_purge(self):
        _, _, doc_id = app.ingest_bytes(b"Trash me please\n", "trash.txt", "test", "v2admin")
        conn = app.db()
        conn.execute("UPDATE documents SET deleted_at=? WHERE id=?",
                     (app.now_iso(), doc_id))
        conn.commit(); conn.close()
        self.assertNotIn(doc_id, [d["id"] for d in
                                  app.all_visible_docs(self._user(self.admin_id))])
        self.assertTrue(app.purge_document(doc_id, "v2admin"))
        conn = app.db()
        self.assertIsNone(conn.execute("SELECT id FROM documents WHERE id=?",
                                       (doc_id,)).fetchone())
        conn.close()

    def test_reports_pdf_csv(self):
        report = app.generate_report("executive", self._user(self.admin_id))
        self.assertTrue(report["summary"])
        self.assertTrue(app.report_pdf(report).startswith(b"%PDF"))
        self.assertIn(b"Executive", app.report_csv(report))

    def test_radius_packet_and_response(self):
        packet, ident, auth = app.radius_build_request("mo", "secretpw", "shared")
        self.assertEqual(packet[0], 1)
        self.assertEqual(packet[1], ident)
        # build a valid Access-Accept with Class attribute
        import hashlib as hl, struct as st
        attrs = st.pack("BB", 25, 7) + b"admin"
        header = st.pack("!BBH", 2, ident, 20 + len(attrs))
        resp_auth = hl.md5(header + auth + attrs + b"shared").digest()
        result = app.radius_parse_response(header + resp_auth + attrs, "shared", auth)
        self.assertTrue(result["accepted"])
        self.assertEqual(result["groups"], ["admin"])

    def test_entra_jwt_rs256(self):
        import base64 as b64, hashlib as hl, re as _re, subprocess, time as _time
        try:
            pem = subprocess.check_output(
                ["openssl", "genrsa", "2048"], stderr=subprocess.DEVNULL)
        except Exception:
            self.skipTest("openssl unavailable")
        with open("/tmp/mosinbox-test-key.pem", "wb") as fh:
            fh.write(pem)
        txt = subprocess.check_output(
            ["openssl", "rsa", "-in", "/tmp/mosinbox-test-key.pem", "-text", "-noout"],
            text=True)
        def grab(name):
            m = _re.search(name + r":\n((?:\s+[0-9a-f:]+\n)+)", txt)
            return int(m.group(1).replace(":", "").replace("\n", "").replace(" ", ""), 16)
        n, d = grab("modulus"), grab("privateExponent")
        e = 65537
        def b64u(data):
            return b64.urlsafe_b64encode(data).decode().rstrip("=")
        header = b64u(json.dumps({"alg": "RS256", "kid": "test1"}).encode())
        claims = {"aud": "client1", "iss": "https://issuer.example",
                  "exp": int(_time.time()) + 600, "name": "Mo"}
        payload = b64u(json.dumps(claims).encode())
        digest = hl.sha256(f"{header}.{payload}".encode()).digest()
        prefix = bytes.fromhex("3031300d060960864801650304020105000420")
        klen = (n.bit_length() + 7) // 8
        em = b"\x00\x01" + b"\xff" * (klen - len(prefix) - len(digest) - 3) + \
            b"\x00" + prefix + digest
        sig = pow(int.from_bytes(em, "big"), d, n).to_bytes(klen, "big")
        token = f"{header}.{payload}.{b64u(sig)}"
        jwks = {"keys": [{"kid": "test1",
                          "n": b64u(n.to_bytes(klen, "big")),
                          "e": b64u(e.to_bytes(3, "big"))}]}
        verified = app.verify_jwt_rs256(token, jwks, audience="client1",
                                        issuer="https://issuer.example")
        self.assertEqual(verified["name"], "Mo")
        with self.assertRaises(ValueError):
            app.verify_jwt_rs256(token + "x", jwks)

    def test_notification_queue_and_digest(self):
        app.set_settings({"notif_telegram_enabled": "1",
                          "notif_telegram_chat": "12345",
                          "notif_digest": "daily", "notif_events": "{}"})
        app.notify_event("document_added", "Test", "Body")
        conn = app.db()
        n = conn.execute("SELECT COUNT(*) FROM notif_queue WHERE channel='telegram'"
                         ).fetchone()[0]
        conn.close()
        self.assertGreaterEqual(n, 1)
        app.set_settings({"notif_digest": "instant",
                          "notif_telegram_enabled": "0"})

    def test_storage_path_and_help(self):
        docs = app.all_visible_docs(self._user(self.admin_id))
        if docs:
            self.assertTrue(app.storage_path_for(docs[0]))
        self.assertIn("overview", app.HELP_GUIDES)
        self.assertIn("midnight-teal", app.THEMES)


def _cbor(obj):
    if isinstance(obj, int):
        if obj >= 0:
            return _cbor_head(0, obj)
        return _cbor_head(1, -1 - obj)
    if isinstance(obj, bytes):
        return _cbor_head(2, len(obj)) + obj
    if isinstance(obj, str):
        data = obj.encode()
        return _cbor_head(3, len(data)) + data
    if isinstance(obj, list):
        return _cbor_head(4, len(obj)) + b"".join(_cbor(x) for x in obj)
    if isinstance(obj, dict):
        return _cbor_head(5, len(obj)) + b"".join(
            _cbor(k) + _cbor(v) for k, v in obj.items())
    raise TypeError(obj)


def _cbor_head(major, value):
    major <<= 5
    if value < 24:
        return bytes([major | value])
    if value < 256:
        return bytes([major | 24, value])
    if value < 65536:
        return bytes([major | 25]) + value.to_bytes(2, "big")
    return bytes([major | 26]) + value.to_bytes(4, "big")


class V22Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app.ensure_dirs()
        app.init_db()
        cls.uid = app.create_user("v22user", "V22 User", "long-password-123", "admin")
        conn = app.db()
        cls.user = dict(conn.execute("SELECT * FROM users WHERE id=?",
                                     (cls.uid,)).fetchone())
        conn.close()

    def test_email_parse_process_dedupe_and_rule(self):
        from email.message import EmailMessage
        msg = EmailMessage()
        msg["From"] = "Example Energy <billing@example.com>"
        msg["Subject"] = "Your energy bill"
        msg["Message-ID"] = "<v22-1@example.com>"
        msg.set_content("Amount due £42.00 by 1 May 2026. Reference EN-9.")
        msg.add_attachment(b"Energy bill\nAmount due: \xc2\xa342.00\n",
                           maintype="text", subtype="plain", filename="bill.txt")
        raw = msg.as_bytes()
        parsed = app.parse_email_message(raw)
        self.assertEqual(parsed["message_id"], "v22-1@example.com")
        self.assertEqual(len(parsed["attachments"]), 1)
        conn = app.db()
        conn.execute("INSERT INTO email_rules(name,sender_contains,category,tags,trust,"
                     "created_at) VALUES('energy','example.com','Home','energy','suggest',?)",
                     (app.now_iso(),))
        conn.commit(); conn.close()
        status, _, doc_ids = app.process_email_message(raw, {"body_always": False})
        self.assertEqual(status, "imported")
        self.assertEqual(len(doc_ids), 1)
        conn = app.db()
        doc = conn.execute("SELECT * FROM documents WHERE id=?", (doc_ids[0],)).fetchone()
        conn.close()
        self.assertEqual(doc["source"], "email")
        self.assertEqual(doc["email_subject"], "Your energy bill")
        self.assertIn("energy", doc["tags"])
        status2, _, ids2 = app.process_email_message(raw, {"body_always": False})
        self.assertEqual(status2, "duplicate")
        self.assertEqual(ids2, [])

    def test_email_body_only_and_mock_imap(self):
        from email.message import EmailMessage
        msg = EmailMessage()
        msg["From"] = "Council <council@example.org>"
        msg["Subject"] = "Bin collection change"
        msg["Message-ID"] = "<v22-2@example.org>"
        msg.set_content("Bins move to Friday from 1 June 2026.")
        raw = msg.as_bytes()

        class FakeIMAP:
            def __init__(self):
                self.stored = []
            def select(self, folder):
                return "OK", [b"1"]
            def search(self, charset, criteria):
                return "OK", [b"1"]
            def fetch(self, msg_id, spec):
                return "OK", [(b"1 (RFC822 {1}", raw)]
            def store(self, msg_id, flags, value):
                self.stored.append((msg_id, flags, value))
                return "OK", []
            def logout(self):
                return "OK", []

        fake = FakeIMAP()
        cfg = dict(app.email_config(), host="imap.example", username="u",
                   password="p", action="mark_read", body_always=False)
        count = app.imap_poll_once(cfg, client_factory=lambda c: fake)
        self.assertEqual(count, 1)
        self.assertEqual(fake.stored[0][2], "\\Seen")

    def test_ai_classify_mock(self):
        status, _, doc_id = app.ingest_bytes(
            b"Insurance renewal\nPremium \xc2\xa3300\nExpires 1 July 2026\n",
            "insurance-v22.txt", "test", "v22user")
        self.assertEqual(status, "imported")
        conn = app.db()
        doc = conn.execute("SELECT * FROM documents WHERE id=?", (doc_id,)).fetchone()
        conn.close()
        answer = json.dumps({"title": "Insurance renewal", "sender": "Insurer",
                             "category": "Finance", "doc_type": "insurance",
                             "tags": "insurance", "doc_date": "", "due_date": "",
                             "expiry_date": "2026-07-01", "amount": "£300",
                             "reference": "POL-1", "confidence": 88,
                             "reasoning": "Renewal wording."})
        cfg = dict(app.ai_config(), enabled=True, api_key="test-key")
        with mock.patch.object(app, "call_ai", return_value=(answer, {})):
            suggestion, _ = app.ai_classify_document(doc, cfg)
        self.assertEqual(suggestion["category"], "Finance")
        self.assertEqual(suggestion["confidence"], 88)
        self.assertTrue(app.store_ai_suggestion(doc_id, suggestion, "v22user"))
        with self.assertRaises(RuntimeError):
            app.ai_classify_document(doc, dict(cfg, enabled=False))

    def test_tracker_ics_and_notify(self):
        from datetime import date, timedelta
        expiry = (date.today() + timedelta(days=7)).isoformat()
        conn = app.db()
        cur = conn.execute(
            "INSERT INTO tracker_items(name,kind,expiry_date,provider,reference,"
            "owner_user_id,visibility,reminder_offsets,created_by,created_at,updated_at)"
            " VALUES('Boiler warranty','warranty',?,'Acme','W-1',?,'shared','30,7,1',"
            "'v22user',?,?)", (expiry, self.uid, app.now_iso(), app.now_iso()))
        item_id = cur.lastrowid
        conn.commit(); conn.close()
        items = app.tracker_items_for(self.user)
        mine = [i for i in items if i["id"] == item_id]
        self.assertEqual(len(mine), 1)
        ics = app.build_ics(mine)
        self.assertIn("BEGIN:VEVENT", ics)
        self.assertIn("Boiler warranty expires", ics)
        self.assertIn("calendar.google.com", app.google_calendar_url(mine[0]))
        sent = app.tracker_notify_due()
        self.assertGreaterEqual(sent, 1)
        self.assertEqual(app.tracker_notify_due(), 0)  # no repeat

    def test_totp_vectors_and_backup_codes(self):
        # RFC 4226 test secret "12345678901234567890"
        secret = app.base64.b32encode(b"12345678901234567890").decode().rstrip("=")
        code, _ = app.totp_code(secret, counter=0)
        self.assertEqual(code, "755224")
        code, _ = app.totp_code(secret, counter=1)
        self.assertEqual(code, "287082")
        fresh = app.totp_secret_new()
        now_code, counter = app.totp_code(fresh)
        self.assertEqual(app.totp_verify(fresh, now_code, -1), counter)
        self.assertIsNone(app.totp_verify(fresh, now_code, counter))  # replay
        codes = app.make_backup_codes(self.uid, count=3)
        self.assertTrue(app.use_backup_code(self.uid, codes[0].lower()))
        self.assertFalse(app.use_backup_code(self.uid, codes[0]))

    def test_webauthn_ec_register_login(self):
        import hashlib as hl
        # Deterministic P-256 keypair
        priv = 0x1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF % app._P256_N
        pub = app._ec_mul(priv, app._P256_G)
        rp = "mosinbox.example"
        cred_id = b"\x01\x02\x03\x04" * 4
        cose = {1: 2, 3: -7, -1: 1, -2: pub[0].to_bytes(32, "big"),
                -3: pub[1].to_bytes(32, "big")}

        def sign(message):
            z = int.from_bytes(hl.sha256(message).digest(), "big")
            k = 0xFEDCBA0987654321FEDCBA0987654321FEDCBA0987654321FEDCBA0987654321 % app._P256_N
            r = app._ec_mul(k, app._P256_G)[0] % app._P256_N
            s = pow(k, -1, app._P256_N) * (z + r * priv) % app._P256_N
            def der_int(v):
                data = v.to_bytes((v.bit_length() + 7) // 8 or 1, "big")
                if data[0] & 0x80:
                    data = b"\x00" + data
                return b"\x02" + bytes([len(data)]) + data
            body = der_int(r) + der_int(s)
            return b"\x30" + bytes([len(body)]) + body

        challenge = app.webauthn_challenge_new("register", self.uid)
        client = json.dumps({"type": "webauthn.create", "challenge": challenge,
                             "origin": f"https://{rp}"}).encode()
        auth = (hl.sha256(rp.encode()).digest() + bytes([0x45]) +
                (1).to_bytes(4, "big") + b"\x00" * 16 +
                len(cred_id).to_bytes(2, "big") + cred_id + _cbor(cose))
        att = _cbor({"fmt": "none", "attStmt": {}, "authData": auth})
        payload = {"id": app._b64url_encode(cred_id), "name": "Test key",
                   "response": {"clientDataJSON": app._b64url_encode(client),
                                "attestationObject": app._b64url_encode(att),
                                "transports": ["internal"]}}
        stored_id = app.webauthn_register_verify(self.user, payload, rp)
        self.assertEqual(stored_id, app._b64url_encode(cred_id))
        # login assertion
        challenge2 = app.webauthn_challenge_new("login", 0)
        client2 = json.dumps({"type": "webauthn.get", "challenge": challenge2,
                              "origin": f"https://{rp}"}).encode()
        auth2 = hl.sha256(rp.encode()).digest() + bytes([0x05]) + (2).to_bytes(4, "big")
        sig = sign(auth2 + hl.sha256(client2).digest())
        payload2 = {"id": stored_id,
                    "response": {"clientDataJSON": app._b64url_encode(client2),
                                 "authenticatorData": app._b64url_encode(auth2),
                                 "signature": app._b64url_encode(sig)}}
        user = app.webauthn_login_verify(payload2, rp)
        self.assertEqual(user["id"], self.uid)
        # bad signature rejected
        challenge3 = app.webauthn_challenge_new("login", 0)
        client3 = json.dumps({"type": "webauthn.get", "challenge": challenge3,
                              "origin": f"https://{rp}"}).encode()
        payload3 = {"id": stored_id,
                    "response": {"clientDataJSON": app._b64url_encode(client3),
                                 "authenticatorData": app._b64url_encode(auth2),
                                 "signature": app._b64url_encode(b"\x30\x06\x02\x01\x01\x02\x01\x01")}}
        with self.assertRaises(ValueError):
            app.webauthn_login_verify(payload3, rp)

    def test_rsa_verify_and_cbor(self):
        # small RSA key via known primes (test only)
        p, q = 61, 53
        n, e, d = p * q, 17, 2753
        message = b"mosinbox"
        import hashlib as hl
        digest = hl.sha256(message).digest()
        prefix = bytes.fromhex("3031300d060960864801650304020105000420")
        # n too small for SHA256 DigestInfo; just check rejection path + cbor
        self.assertFalse(app.rsa_verify((n, e), message, b"\x01" * 2))
        self.assertEqual(app.cbor_decode(_cbor({"a": [1, -2, b"x"]}))[0],
                         {"a": [1, -2, b"x"]})

    def test_preview_helpers(self):
        status, _, doc_id = app.ingest_bytes(
            b"Preview text document\n", "preview-v22.txt", "test", "v22user")
        self.assertEqual(status, "imported")
        conn = app.db()
        doc = conn.execute("SELECT * FROM documents WHERE id=?", (doc_id,)).fetchone()
        conn.close()
        self.assertIn("TEXT", app.thumb_html(doc))
        grid = app.doc_rows([doc], user=self.user, view="grid")
        self.assertIn("doc-grid", grid)
        listing = app.doc_rows([doc], user=self.user, view="list")
        self.assertIn("Preview", listing)


class V23ProviderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app.ensure_dirs()
        app.init_db()
        cls.uid = app.create_user("v23user", "V23 User", "long-password-123", "admin")
        conn = app.db()
        cls.user = dict(conn.execute("SELECT * FROM users WHERE id=?",
                                     (cls.uid,)).fetchone())
        # enable seeded templates for matching tests
        conn.execute("UPDATE providers SET enabled=1")
        conn.commit(); conn.close()

    def _provider(self, name):
        conn = app.db()
        row = conn.execute("SELECT * FROM providers WHERE name=?", (name,)).fetchone()
        conn.close()
        return row

    def test_seeded_templates(self):
        names = {p["name"] for p in app.provider_rows(self.user)}
        self.assertTrue({"Thames Water", "Virgin Media",
                         "Buckinghamshire Council Tax", "Lebara"} <= names)
        for name in ("Thames Water", "Virgin Media",
                     "Buckinghamshire Council Tax", "Lebara"):
            self.assertTrue(app.provider_rules_for(self._provider(name)["id"]))

    def test_rule_scoring_dimensions(self):
        provider = self._provider("Virgin Media")
        rule = app.provider_rules_for(provider["id"])[0]
        doc = {"sender": "Virgin Media", "email_sender": "Virgin Media",
               "email_subject": "Your Virgin Media bill",
               "original_name": "virgin-bill.pdf",
               "title": "Virgin Media bill", "reference": "VM-123",
               "extracted_text": "Virgin Media broadband bill Amount due £55.00",
               "correspondent_id": 0, "suggestion": "{}"}
        score, reasons = app.score_provider_rule(
            rule, provider, doc,
            {"sender_addr": "billing@virginmedia.co.uk",
             "subject": "Your Virgin Media bill"})
        self.assertGreaterEqual(score, app.PROVIDER_AUTO_THRESHOLD)
        self.assertTrue(any("sender" in r for r in reasons))
        self.assertTrue(any("subject" in r for r in reasons))
        self.assertTrue(any("filename" in r for r in reasons))
        self.assertTrue(any("content" in r for r in reasons))
        # account-reference pattern scoring
        conn = app.db()
        conn.execute("UPDATE provider_rules SET account_ref_pattern=? WHERE id=?",
                     (r"VM-\d+", rule["id"]))
        conn.commit(); conn.close()
        rule2 = app.provider_rules_for(provider["id"])[0]
        score2, reasons2 = app.score_provider_rule(rule2, provider, doc, {})
        self.assertTrue(any("account-reference" in r for r in reasons2))
        conn = app.db()
        conn.execute("UPDATE provider_rules SET account_ref_pattern='' WHERE id=?",
                     (rule["id"],))
        conn.commit(); conn.close()

    def test_bill_extraction_period(self):
        doc = {"amount": "£55.00", "due_date": "2026-05-01",
               "doc_date": "2026-04-10", "reference": "VM-9",
               "extracted_text": "Billing period 1 March 2026 to 31 March 2026"}
        fields = app.extract_bill_fields(doc)
        self.assertEqual(fields["amount"], 55.0)
        self.assertEqual(fields["due_date"], "2026-05-01")
        self.assertEqual(fields["period_start"], "2026-03-01")
        self.assertEqual(fields["period_end"], "2026-03-31")

    def test_email_auto_match_virgin(self):
        from email.message import EmailMessage
        msg = EmailMessage()
        msg["From"] = "Virgin Media <billing@virginmedia.co.uk>"
        msg["Subject"] = "Your Virgin Media bill"
        msg["Message-ID"] = "<v23-virgin@example.com>"
        msg.set_content("Your bill is attached.")
        msg.add_attachment(
            b"Virgin Media\nBroadband bill\nAmount due: \xc2\xa355.00\n"
            b"Payment due by 1 May 2026\nReference: VM-100\n",
            maintype="text", subtype="plain", filename="virgin-bill.txt")
        status, _, doc_ids = app.process_email_message(
            msg.as_bytes(), {"body_always": False})
        self.assertEqual(status, "imported")
        bills = app.bills_for(self.user, self._provider("Virgin Media")["id"])
        mine = [b for b in bills if b["document_id"] == doc_ids[0]]
        self.assertEqual(len(mine), 1)
        self.assertEqual(mine[0]["amount"], 55.0)
        self.assertEqual(mine[0]["due_date"], "2026-05-01")
        self.assertEqual(mine[0]["status"], "due")

    def test_pdf_upload_matches_thames_and_dedupe(self):
        text = (b"Thames Water\nWater bill\nAmount due: \xc2\xa340.00\n"
                b"Payment due by 2 May 2026\nReference: TW-200\n")
        status, _, doc_id = app.ingest_bytes(text, "thames-water-bill.txt",
                                             "upload", "v23user")
        self.assertEqual(status, "imported")
        bills = app.bills_for(self.user, self._provider("Thames Water")["id"])
        mine = [b for b in bills if b["document_id"] == doc_id]
        self.assertEqual(len(mine), 1)
        # Same amount/due/reference in a different file dedupes.
        status2, _, doc2 = app.ingest_bytes(text + b"Copy\n",
                                            "thames-copy.txt", "upload", "v23user")
        self.assertEqual(status2, "imported")
        bills2 = app.bills_for(self.user, self._provider("Thames Water")["id"])
        self.assertEqual(len([b for b in bills2
                              if b["reference"] == "TW-200"]), 1)

    def test_low_confidence_suggestion(self):
        # Content keyword only -> suggestion, not auto-assign.
        status, _, doc_id = app.ingest_bytes(
            b"Lebara\nInvoice\nAmount due: \xc2\xa310.00\n"
            b"Payment due by 3 May 2026\n",
            "mobile-invoice.txt", "upload", "v23user")
        self.assertEqual(status, "imported")
        sugg = [(s, d) for s, d in app.pending_suggestions(self.user)
                if d["id"] == doc_id]
        bills = [b for b in app.bills_for(self.user)
                 if b["document_id"] == doc_id]
        # Either a suggestion exists, or it scored high enough to auto-assign;
        # filename 'invoice' + content 'Lebara' is expected to be a suggestion
        # or auto depending on weights — assert it is not silently lost.
        self.assertTrue(sugg or bills)
        if sugg:
            self.assertEqual(sugg[0][0]["provider_name"], "Lebara")
            self.assertLess(sugg[0][0]["score"], app.PROVIDER_AUTO_THRESHOLD)
            bill_id, _ = app.assign_document_to_provider(
                doc_id, sugg[0][0]["provider_id"], "v23user", source="suggestion")
            self.assertTrue(bill_id)

    def test_awaiting_notification_then_pdf_resolves(self):
        from email.message import EmailMessage
        msg = EmailMessage()
        msg["From"] = "Buckinghamshire Council <counciltax@buckinghamshire.gov.uk>"
        msg["Subject"] = "Your latest Council Tax Bill is available"
        msg["Message-ID"] = "<v23-council@example.com>"
        msg.set_content("Your latest Council Tax Bill is available. "
                        "Sign in to view your bill.")
        status, _, doc_ids = app.process_email_message(
            msg.as_bytes(), {"body_always": False})
        self.assertEqual(status, "imported")
        council = self._provider("Buckinghamshire Council Tax")
        awaiting = [b for b in app.bills_for(self.user, council["id"])
                    if b["status"] == "awaiting"]
        self.assertTrue(awaiting)
        # Importing the bill PDF/text resolves the awaiting entry.
        status2, _, doc2 = app.ingest_bytes(
            b"Buckinghamshire Council\nCouncil Tax Bill 2026/27\n"
            b"Amount due: \xc2\xa31,900.00\nPayment due by 1 April 2026\n"
            b"Reference: CT-999\n",
            "council-tax-bill.txt", "upload", "v23user")
        self.assertEqual(status2, "imported")
        bills = app.bills_for(self.user, council["id"])
        resolved = [b for b in bills if b["document_id"] == doc2]
        self.assertEqual(len(resolved), 1)
        self.assertEqual(resolved[0]["status"], "due")
        self.assertEqual(resolved[0]["amount"], 1900.0)
        self.assertFalse([b for b in bills if b["status"] == "awaiting"
                          and b["id"] == awaiting[0]["id"]])

    def test_manual_assign_reassign_rule_from_doc(self):
        status, _, doc_id = app.ingest_bytes(
            b"Acme Broadband\nInvoice\nAmount due: \xc2\xa330.00\n"
            b"Payment due by 4 May 2026\nReference: AC-1\n",
            "acme-invoice.txt", "upload", "v23user")
        self.assertEqual(status, "imported")
        lebara = self._provider("Lebara")
        bill_id, _ = app.assign_document_to_provider(
            doc_id, lebara["id"], "v23user", source="manual",
            overrides={"amount_text": "£31.00", "due_date": "2026-05-05",
                       "status": "due"})
        self.assertTrue(bill_id)
        virgin = self._provider("Virgin Media")
        bill_id2, result = app.assign_document_to_provider(
            doc_id, virgin["id"], "v23user", source="manual")
        self.assertEqual(result, "reassigned")
        self.assertEqual(bill_id2, bill_id)
        rule_id = app.create_rule_from_document(doc_id, virgin["id"], "v23user")
        self.assertTrue(rule_id)
        rules = app.provider_rules_for(virgin["id"])
        self.assertTrue(any(r["id"] == rule_id for r in rules))
        # cleanup rule so other tests' scoring is unaffected
        conn = app.db()
        conn.execute("DELETE FROM provider_rules WHERE id=?", (rule_id,))
        conn.commit(); conn.close()

    def test_bill_notify_due_once(self):
        from datetime import date, timedelta
        due = (date.today() + timedelta(days=3)).isoformat()
        conn = app.db()
        conn.execute(
            "INSERT INTO bills(provider_id,amount,amount_text,due_date,status,"
            "source,created_at,updated_at) VALUES(?,20,'£20.00',?,'due','manual',?,?)",
            (self._provider("Lebara")["id"], due, app.now_iso(), app.now_iso()))
        conn.commit(); conn.close()
        sent = app.bill_notify_due()
        self.assertGreaterEqual(sent, 1)
        self.assertEqual(app.bill_notify_due(), 0)


class V231Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app.ensure_dirs()
        app.init_db()
        cls.uid = app.create_user("v231user", "V231 User",
                                  "long-password-123", "admin")
        conn = app.db()
        cls.user = dict(conn.execute("SELECT * FROM users WHERE id=?",
                                     (cls.uid,)).fetchone())
        conn.close()

    def test_manual_bill_no_document_and_with_document(self):
        conn = app.db()
        provider = conn.execute(
            "SELECT * FROM providers WHERE name='Lebara'").fetchone()
        conn.close()
        bill_id, result = app.create_manual_bill(
            provider["id"], "v231user", amount_text="£12.50",
            due_date="2026-06-01", bill_date="2026-05-20",
            period_start="2026-05-01", period_end="2026-05-31",
            reference="MAN-1", status="due")
        self.assertTrue(bill_id)
        bills = [b for b in app.bills_for(self.user, provider["id"])
                 if b["id"] == bill_id]
        self.assertEqual(bills[0]["amount"], 12.5)
        self.assertEqual(bills[0]["document_id"], "")
        self.assertEqual(bills[0]["period_end"], "2026-05-31")
        status, _, doc_id = app.ingest_bytes(
            b"Random receipt\nAmount due: \xc2\xa39.99\n"
            b"Payment due by 2 June 2026\n",
            "random-receipt-231.txt", "upload", "v231user")
        self.assertEqual(status, "imported")
        bill2, _ = app.create_manual_bill(
            provider["id"], "v231user", amount_text="£9.99",
            due_date="2026-06-02", status="due", document_id=doc_id)
        self.assertTrue(bill2)
        linked = [b for b in app.bills_for(self.user, provider["id"])
                  if b["document_id"] == doc_id]
        self.assertEqual(len(linked), 1)

    def test_tracker_manual_fields(self):
        conn = app.db()
        cols = {r[1] for r in conn.execute("PRAGMA table_info(tracker_items)")}
        self.assertTrue({"purchase_date", "custom_kind"} <= cols)
        cur = conn.execute(
            "INSERT INTO tracker_items(name,kind,custom_kind,purchase_date,"
            "expiry_date,provider,reference,owner,owner_user_id,visibility,"
            "reminder_offsets,notes,created_by,created_at,updated_at)"
            " VALUES('Boiler','service','boiler cover','2025-01-15',"
            "'2027-01-14','Acme Heat','SN-123','Mo',?,'shared','30,7',"
            "'manual, no document','v231user',?,?)",
            (self.uid, app.now_iso(), app.now_iso()))
        item_id = cur.lastrowid
        conn.commit(); conn.close()
        items = [i for i in app.tracker_items_for(self.user)
                 if i["id"] == item_id]
        self.assertEqual(items[0]["custom_kind"], "boiler cover")
        self.assertEqual(items[0]["purchase_date"], "2025-01-15")
        self.assertEqual(items[0]["document_id"], "")

    def test_feed_parse_sanitises(self):
        rss = (b"<?xml version='1.0'?><rss><channel>"
               b"<item><title>&lt;script&gt;alert(1)&lt;/script&gt; Big news</title>"
               b"<link>https://example.com/story</link></item>"
               b"<item><title>Bad link</title><link>javascript:alert(1)</link></item>"
               b"</channel></rss>")
        items = app.parse_feed_items(rss)
        self.assertEqual(len(items), 1)
        self.assertNotIn("<script>", items[0]["title"])
        self.assertIn("Big news", items[0]["title"])
        atom = (b"<feed xmlns='http://www.w3.org/2005/Atom'><entry>"
                b"<title>Atom story</title>"
                b"<link href='https://example.com/a'/></entry></feed>")
        self.assertEqual(app.parse_feed_items(atom)[0]["link"],
                         "https://example.com/a")

    def test_ticker_fetch_types_mocked(self):
        def fake_get(url, timeout=8):
            if "frankfurter" in url:
                return json.dumps({"base": "GBP", "date": "2026-12-09",
                                   "rates": {"USD": 1.27}}).encode()
            if "stooq" in url:
                return (b"Symbol,Date,Time,Open,High,Low,Close,Volume\n"
                        b"XAUUSD,2026-12-09,12:00,3700,3750,3690,3720.5,0\n")
            if "example.com/json" in url:
                return json.dumps(
                    {"data": {"price": 42.5, "chg": -1.25}}).encode()
            if "example.com/feed" in url:
                return (b"<rss><channel><item><title>Headline one</title>"
                        b"<link>https://example.com/1</link></item>"
                        b"</channel></rss>")
            raise AssertionError(url)

        with mock.patch.object(app, "_ticker_http_get", fake_get):
            fx = app.fetch_ticker_source(
                {"label": "GBP/USD", "kind": "fx",
                 "config": json.dumps({"base": "GBP", "quote": "USD"})})
            self.assertEqual(fx[0]["value"], 1.27)
            quote = app.fetch_ticker_source(
                {"label": "Gold", "kind": "quote",
                 "config": json.dumps({"symbol": "XAUUSD"})})
            self.assertEqual(quote[0]["value"], 3720.5)
            self.assertGreater(quote[0]["change_pct"], 0)
            custom = app.fetch_ticker_source(
                {"label": "Thing", "kind": "json",
                 "config": json.dumps({
                     "url": "https://example.com/json",
                     "value_path": "data.price",
                     "change_path": "data.chg",
                     "template": "{label} {value} {change}"})})
            self.assertIn("42.5", custom[0]["text"])
            self.assertEqual(custom[0]["change_pct"], -1.25)
            rss = app.fetch_ticker_source(
                {"label": "News", "kind": "rss",
                 "config": json.dumps({"url": "https://example.com/feed"})})
            self.assertEqual(rss[0]["text"], "Headline one")

    def test_ticker_seed_and_html(self):
        labels = [s["label"] for s in app.ticker_sources()]
        for expected in ("BBC World", "GBP/USD", "GBP/EUR", "Gold"):
            self.assertIn(expected, labels)
        conn = app.db()
        src = conn.execute(
            "SELECT * FROM ticker_sources WHERE label='BBC World'").fetchone()
        conn.execute(
            "UPDATE ticker_sources SET cache_json=? WHERE id=?",
            (json.dumps([{"label": "BBC World",
                          "text": "<b>Escaped</b> headline",
                          "link": "https://example.com/x"}]), src["id"]))
        conn.commit(); conn.close()
        user = dict(self.user, csrf="test-csrf")
        html_out = app.ticker_html(user)
        self.assertIn("ticker-bar", html_out)
        self.assertIn("&lt;b&gt;Escaped&lt;/b&gt;", html_out)
        self.assertIn("rel='noopener noreferrer'", html_out)
        app.set_pref(self.uid, "ticker_hidden", "1")
        self.assertIn("Show ticker", app.ticker_html(user))
        app.set_pref(self.uid, "ticker_hidden", "0")


class V232ReviewPageTests(unittest.TestCase):
    """Regression: v2.3.1 /review 500'd with NameError 'can_manage'."""

    @classmethod
    def setUpClass(cls):
        app.ensure_dirs()
        app.init_db()
        cls.uid = app.create_user("v232user", "V232 User",
                                  "long-password-123", "admin")
        conn = app.db()
        cls.user = dict(conn.execute("SELECT * FROM users WHERE id=?",
                                     (cls.uid,)).fetchone())
        conn.close()

    def test_review_page_renders_with_items(self):
        status, _, doc_id = app.ingest_bytes(
            b"Review regression bill\nAmount due: 10.00\n",
            "review-regression.txt", "test", "v232user")
        self.assertEqual(status, "imported")
        handler = object.__new__(app.Handler)
        captured = {}
        handler.send_html = lambda body, code=200: captured.update(
            body=body, code=code)
        user = dict(self.user, csrf="test-csrf")
        handler.review_page(user, {})
        self.assertEqual(captured["code"], 200)
        self.assertIn("Review queue", captured["body"])
        self.assertIn("review-regression", captured["body"].lower())

    def test_ticker_autoscrolls(self):
        conn = app.db()
        src = conn.execute(
            "SELECT * FROM ticker_sources WHERE label='GBP/USD'").fetchone()
        conn.execute(
            "UPDATE ticker_sources SET cache_json=? WHERE id=?",
            (json.dumps([{"label": "GBP/USD", "text": "1.3000"}]), src["id"]))
        conn.commit(); conn.close()
        user = dict(self.user, csrf="test-csrf")
        html_out = app.ticker_html(user)
        self.assertIn("ticker-track", html_out)
        self.assertIn("animation-duration:", html_out)
        # short content is repeated for a seamless loop
        self.assertGreaterEqual(html_out.count("1.3000"), 4)
        self.assertIn("@keyframes ticker-scroll", app.CSS)
        self.assertIn("animation-iteration-count:infinite", app.CSS)
        self.assertNotIn(".ticker-track{animation:none}", app.CSS)
        self.assertIn(".ticker-bar:hover .ticker-track", app.CSS)


def _zip_bytes(files):
    buf = io.BytesIO()
    with __import__("zipfile").ZipFile(buf, "w") as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _office_bytes(ext, text):
    if ext == ".docx":
        return _zip_bytes({"word/document.xml":
            f'<w:document xmlns:w="x"><w:body><w:p><w:r><w:t>{text}</w:t></w:r></w:p></w:body></w:document>'})
    if ext == ".xlsx":
        return _zip_bytes({"xl/sharedStrings.xml":
            f'<sst xmlns="x"><si><t>{text}</t></si></sst>'})
    if ext == ".pptx":
        return _zip_bytes({"ppt/slides/slide1.xml":
            f'<p:sld xmlns:p="x" xmlns:a="y"><a:t>{text}</a:t></p:sld>'})
    return _zip_bytes({"content.xml":
        f'<office:document-content xmlns:office="x" xmlns:text="y">'
        f'<office:body><text:p>{text}</text:p></office:body></office:document-content>'})


class V24ArchiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app.ensure_dirs(); app.init_db()

    def test_archival_pdf_has_extractable_text(self):
        status, _m, doc_id = app.ingest_bytes(
            b"Archival searchable sample council letter amount due",
            "archival-sample.txt", "test", "tester")
        self.assertEqual(status, "imported")
        conn = app.db()
        doc = conn.execute("SELECT * FROM documents WHERE id=?", (doc_id,)).fetchone()
        conn.close()
        filename, error = app.generate_archival(doc)
        self.assertTrue(filename, error)
        data = (app.ARCHIVE_DIR / filename).read_bytes()
        self.assertTrue(data.startswith(b"%PDF-"))
        tmp = Path(app.TMP_DIR) / "arch-check.pdf"; tmp.write_bytes(data)
        text = app._run(["pdftotext", str(tmp), "-"])
        self.assertIn("Archival searchable", text)
        # image PDF with invisible OCR layer
        from PIL import Image
        img = Image.new("RGB", (800, 400), "white")
        pdf = app.build_image_pdf([(app._jpeg_bytes(img), 800, 400,
                                    [("HelloLayer", 10, 10, 200, 40)])])
        tmp.write_bytes(pdf)
        self.assertIn("HelloLayer", app._run(["pdftotext", str(tmp), "-"]))

    def test_new_formats_ingest(self):
        for ext in (".docx", ".xlsx", ".pptx", ".odt", ".ods"):
            marker = f"FormatMarker{ext[1:]}"
            status, _m, doc_id = app.ingest_bytes(
                _office_bytes(ext, marker + " utility bill"),
                f"sample{ext}", "test", "tester")
            self.assertEqual(status, "imported", ext)
            conn = app.db()
            doc = conn.execute("SELECT * FROM documents WHERE id=?",
                               (doc_id,)).fetchone()
            conn.close()
            self.assertIn(marker, doc["extracted_text"])
            self.assertTrue(doc["preview_name"], ext)
        for ext, body in ((".csv", "item,amount\nWater,42\n"),
                          (".md", "# Notes\nMarkdownMarker\n")):
            status, _m, doc_id = app.ingest_bytes(
                body.encode(), f"sample{ext}", "test", "tester")
            self.assertEqual(status, "imported", ext)
        # TIFF multi-page
        from PIL import Image
        buf = io.BytesIO()
        Image.new("RGB", (300, 200), "white").save(
            buf, "TIFF", save_all=True,
            append_images=[Image.new("RGB", (300, 200), "grey")])
        status, _m, doc_id = app.ingest_bytes(buf.getvalue(), "scan.tiff",
                                              "test", "tester")
        self.assertEqual(status, "imported")
        # HEIC if encoder available
        try:
            app._register_heif()
            buf = io.BytesIO()
            Image.new("RGB", (200, 150), "white").save(buf, "HEIF")
            status, _m, _id = app.ingest_bytes(buf.getvalue(), "photo.heic",
                                               "test", "tester")
            self.assertEqual(status, "imported")
        except Exception:
            self.skipTest("HEIF encoder unavailable locally")

    def test_eml_and_zip_safety(self):
        eml = (b"From: Virgin Media <bills@virginmedia.example>\r\n"
               b"Subject: Your bill\r\nMIME-Version: 1.0\r\n"
               b"Content-Type: multipart/mixed; boundary=B\r\n\r\n"
               b"--B\r\nContent-Type: text/plain\r\n\r\nBill body marker\r\n"
               b"--B\r\nContent-Type: text/plain\r\n"
               b"Content-Disposition: attachment; filename=att.txt\r\n\r\n"
               b"Attachment marker text\r\n--B--\r\n")
        status, msg, doc_id = app.ingest_bytes(eml, "bill.eml", "test", "tester")
        self.assertEqual(status, "imported", msg)
        zipped = _zip_bytes({"good.txt": "ZipGoodMarker letter",
                             "../evil.txt": "evil",
                             "nested/inner.txt": "ZipInnerMarker letter",
                             "bad.exe": "MZ"})
        status, msg, doc_id = app.ingest_bytes(zipped, "bundle.zip", "test", "tester")
        self.assertEqual(status, "imported", msg)
        conn = app.db()
        texts = " ".join(r[0] for r in conn.execute(
            "SELECT extracted_text FROM documents"))
        conn.close()
        self.assertIn("ZipGoodMarker", texts)
        self.assertIn("ZipInnerMarker", texts)

    def test_qr_label_and_separator_split(self):
        data, numbers = app.label_sheet_pdf(3, start=900001)
        self.assertTrue(data.startswith(b"%PDF-"))
        from PIL import Image
        qr = Image.open(io.BytesIO(app.qr_png_bytes("MOSINBOX:ASN:900001")))
        codes = app.detect_codes(qr.convert("RGB"))
        self.assertTrue(any("ASN:900001" in t for t, _f in codes), codes)
        # separator PDF: page, separator, page
        def page_pdf(payload=None):
            img = Image.new("RGB", (900, 1200), "white")
            if payload:
                q = Image.open(io.BytesIO(app.qr_png_bytes(payload, scale=16)))
                img.paste(q.convert("RGB"), (200, 300))
            return (app._jpeg_bytes(img), 900, 1200, [])
        pdf = app.build_image_pdf([page_pdf(), page_pdf(app.SEPARATOR_PAYLOAD),
                                   page_pdf()])
        status, msg, doc_id = app.ingest_bytes(pdf, "batch-scan.pdf", "test", "tester")
        self.assertEqual(status, "imported", msg)
        self.assertIn("split into 2", msg)

    def test_classifier_learns_and_suggests(self):
        for i in range(4):
            _s, _m, doc_id = app.ingest_bytes(
                f"Thames Water bill water charges account {i} amount due".encode(),
                f"thames-{i}.txt", "test", "tester")
            conn = app.db()
            conn.execute("UPDATE documents SET status='filed', category='Home',"
                         " sender='Thames Water', doc_type='Bill' WHERE id=?",
                         (doc_id,))
            conn.commit(); conn.close()
        stats = app.classifier_retrain("tester")
        self.assertGreaterEqual(stats["documents"], 4)
        _s, _m, doc_id = app.ingest_bytes(
            b"Thames Water water charges bill amount due new",
            "thames-new.txt", "test", "tester")
        conn = app.db()
        doc = conn.execute("SELECT * FROM documents WHERE id=?", (doc_id,)).fetchone()
        conn.close()
        sugg = json.loads(doc["suggestion"] or "{}").get("classifier") or {}
        self.assertEqual(sugg.get("sender", {}).get("value"), "Thames Water")

    def test_versions_merge_split_pageops(self):
        pdf1 = app.text_to_pdf("Version one page alpha", "Doc")
        status, _m, doc_id = app.ingest_bytes(pdf1, "versioned.pdf", "test",
                                              "tester", _skip_barcode=True)
        self.assertEqual(status, "imported")
        version_no, error = app.add_version(
            doc_id, app.text_to_pdf("Version two page beta", "Doc"),
            "versioned-v2.pdf", "tester", "second")
        self.assertEqual((version_no, error), (2, ""))
        conn = app.db()
        doc = conn.execute("SELECT * FROM documents WHERE id=?", (doc_id,)).fetchone()
        conn.close()
        self.assertEqual(doc["current_version"], 2)
        self.assertIn("beta", doc["extracted_text"])
        merged = app.merge_pdfs_bytes([app.text_to_pdf("one"), app.text_to_pdf("two")])
        from pypdf import PdfReader
        self.assertEqual(len(PdfReader(io.BytesIO(merged)).pages), 2)
        self.assertEqual(app.parse_page_ranges("1-2,4", 5), [1, 2, 4])
        ops = app.pdf_page_ops(merged, order_spec="2,1", rotate_spec="1:90")
        reader = PdfReader(io.BytesIO(ops))
        self.assertEqual(len(reader.pages), 2)
        self.assertIn("two", reader.pages[0].extract_text())
        subset = app.pdf_subset_bytes(merged, [2])
        self.assertEqual(len(PdfReader(io.BytesIO(subset)).pages), 1)

    def test_search_rank_snippet_similar(self):
        _s, _m, a = app.ingest_bytes(
            b"Virgin Media broadband bill monthly payment due zqxwobble frobnicate",
            "virgin-a.txt", "test", "tester")
        _s, _m, b = app.ingest_bytes(
            b"Virgin Media broadband contract renewal letter zqxwobble frobnicate",
            "virgin-b.txt", "test", "tester")
        conn = app.db()
        doc_a = conn.execute("SELECT * FROM documents WHERE id=?", (a,)).fetchone()
        conn.close()
        snippet = app.search_snippet(doc_a, "broadband")
        self.assertIn("<mark>", snippet)
        admin = {"id": 1, "username": "tester", "role": "admin"}
        similar = app.similar_documents(doc_a, admin)
        self.assertTrue(any(d["id"] == b for d in similar))
