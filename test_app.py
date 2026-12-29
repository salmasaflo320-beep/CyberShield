"""اختبارات على قاعدة بيانات مؤقتة."""
import io
import re
import tempfile
import unittest
from pathlib import Path

import database as db
import scanner

tmp = Path(tempfile.mkdtemp())
db.DATA, db.QUARANTINE, db.DB_PATH = tmp, tmp / "quarantine", tmp / "t.db"
from app import app  # noqa: E402


class ScannerTest(unittest.TestCase):
    def test_clean(self):
        self.assertEqual(scanner.analyze("a.txt", b"hello world")["level"], "آمن")

    def test_malicious(self):
        r = scanner.analyze("invoice.pdf.bat", b"vssadmin delete shadows /all")
        self.assertEqual(r["level"], "حرج")

    def test_disguised_exe(self):
        self.assertGreaterEqual(scanner.analyze("photo.jpg", b"MZ\x00\x00")["score"], 35)


class WebTest(unittest.TestCase):
    def test_full_flow(self):
        c = app.test_client()

        def token(url):
            return re.search(r'name="csrf" value="(\w+)"', c.get(url).text).group(1)

        c.post("/login", data={"csrf": token("/login"), "mode": "register",
                               "username": "admin", "password": "password123"})
        r = c.post("/scan", data={"csrf": token("/scan"), "files": (
            io.BytesIO(b"vssadmin delete shadows"), "x.pdf.bat")}, follow_redirects=True)
        self.assertIn("حرج", r.text)
        self.assertEqual(len(list(db.QUARANTINE.iterdir())), 1)
        for url in ["/", "/scan", "/history", "/monitor", "/firewall", "/settings",
                    "/reports", "/reports.csv", "/about", "/api/activity", "/result/1"]:
            self.assertEqual(c.get(url).status_code, 200, url)
        t = token("/")
        c.post("/firewall", data={"csrf": t, "kind": "ext", "value": "iso"})
        c.post("/tools/clean", data={"csrf": t})
        c.post("/scan/folder", data={"csrf": t, "path": str(Path(__file__).parent / "templates")})
        c.post("/result/1/delete", data={"csrf": t})
        self.assertEqual(list(db.QUARANTINE.iterdir()), [])
        self.assertEqual(c.post("/logout", data={}).status_code, 400)


if __name__ == "__main__":
    unittest.main()
