import json
import os
import tempfile
from pathlib import Path
from unittest import TestCase

os.environ["SNEBASTAR_ORIGIN"] = "https://testserver"
os.environ["SNEBASTAR_PASSWORD"] = "test-password-not-for-production-12345"
os.environ["SNEBASTAR_SESSION_SECRET"] = "test-signing-secret-not-for-production-12345"

from fastapi.testclient import TestClient
from server import app as module

class ServerTest(TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        module.DB = Path(self.temp.name) / "test.sqlite3"
        module.STEAM_DIR = Path(self.temp.name) / "steam"
        module.STEAM_DIR.mkdir()
        (module.STEAM_DIR / "steam.json").write_text('{"library":[],"finished":{}}')
        module.attempts.clear()
        self.client = TestClient(module.app, base_url="https://testserver")
        self.headers = {"Origin": "https://testserver", "X-SnebaStar": "1"}

    def login(self):
        r = self.client.post("/login", data={"password": module.PASSWORD}, headers=self.headers, follow_redirects=False)
        self.assertEqual(r.status_code, 303)
        self.assertIn("HttpOnly", r.headers["set-cookie"])
        self.assertIn("Secure", r.headers["set-cookie"])

    def migrate(self):
        items = {"p_s960990": '{"s":"play","b":false,"t":123}', "p_doom2016": '{"s":"play","b":false,"t":124}', "rating_stray": '{"score":9}', "steam": '["stray"]', "hook":"[]", "layout": '{"strictExtraSeries":"S-NFS"}', "path41_status":"1"}
        r = self.client.post("/api/migrate", json={"format":"snebastar-cloud-v1","items":items}, headers=self.headers)
        self.assertEqual(r.status_code, 200)
        return items

    def test_auth_and_origin(self):
        self.assertEqual(self.client.get("/api/storage").status_code, 401)
        self.assertEqual(self.client.get("/steam-data/steam.json").status_code, 401)
        self.assertEqual(self.client.post("/login", data={"password":module.PASSWORD}).status_code, 403)
        self.login()
        self.assertEqual(self.client.get("/api/storage").json()["initialized"], False)
        self.assertEqual(self.client.post("/api/migrate",json={},headers={"Origin":"https://evil.example","X-SnebaStar":"1"}).status_code,403)
        self.assertEqual(self.client.get("/steam-data/steam.json").status_code, 200)
        self.assertEqual(self.client.get("/",follow_redirects=False).headers["location"],"/migration")

    def test_migration_and_conflict(self):
        self.login()
        items = self.migrate()
        self.assertEqual(self.client.get("/api/storage").json()["items"],items)
        self.assertEqual(self.client.post("/api/migrate",json={"format":"snebastar-cloud-v1","items":items},headers=self.headers).status_code,409)
        update = {"revision":1,"key":"p_s960990","value":'{"s":"done","t":500}'}
        self.assertEqual(self.client.post("/api/storage",json=update,headers=self.headers).json()["revision"],2)
        update["key"]="p_doom2016"
        self.assertEqual(self.client.post("/api/storage",json=update,headers=self.headers).status_code,409)
        self.assertEqual(self.client.get("/backup").json()["items"]["p_doom2016"],items["p_doom2016"])
        self.assertEqual(self.client.get("/api/revision").json()["revision"],2)
        self.assertEqual(self.client.post("/logout",headers=self.headers,follow_redirects=False).status_code,303)
        self.assertEqual(self.client.get("/api/storage").status_code,401)

    def test_validation(self):
        self.login()
        self.migrate()
        self.assertEqual(self.client.post("/api/storage",json={"revision":1,"key":"p_s960990","value":'{"s":"bogus"}'},headers=self.headers).status_code,400)
        self.assertEqual(self.client.post("/api/storage",json={"revision":1,"key":"../../secret","value":"{}"},headers=self.headers).status_code,400)
        self.assertEqual(self.client.get("/api/revision").json()["revision"],1)
