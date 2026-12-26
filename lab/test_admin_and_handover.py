"""End-to-end tests for multi-card vault, Admin Portal API, history screenshots, and live Handover."""
from __future__ import annotations

import asyncio
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

LAB = Path(__file__).resolve().parent
ROOT = LAB.parent
sys.path.insert(0, str(LAB))

from admin_portal import create_server
from vault_store import VaultStore

OBSCURA_BIN = os.getenv("OBSCURA_BIN") or shutil.which("obscura") or ""


class LoginMerchant(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _html(self, body: str):
        raw = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.path == "/login":
            self._html("""<!doctype html><title>Merchant Login</title>
            <form method="post" action="/do-login">
              <label>Email <input id="email" name="email" type="email"></label>
              <label>Password <input id="pw" name="password" type="password"></label>
              <button type="submit">Sign In</button>
            </form>""")
        else:
            self._html("<h1>Welcome back!</h1><p>Logged in successfully.</p>")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        data = {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode("utf-8")).items()}
        self.server.logins.append(data)
        self._html("<!doctype html><title>Account</title><h1>Signed in as " + data.get("email", "") + "</h1>")


def _api(port: int, token: str, path: str, method: str = "GET", body=None):
    url = f"http://127.0.0.1:{port}{path}"
    raw = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(
        url,
        data=raw,
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        method=method,
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _extract(res) -> dict:
    if res.structuredContent:
        val = res.structuredContent.get("result", res.structuredContent)
        if isinstance(val, str):
            try:
                return json.loads(val)
            except Exception:
                return {"raw": val}
        return val
    return json.loads(res.content[0].text)


class AdminAndHandoverTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.vault_dir = Path(self.tmp.name)
        self.portal, self.ctx = create_server(vault_dir=self.vault_dir, port=0)
        self.port = self.portal.server_port
        self.token = self.ctx.token
        threading.Thread(target=self.portal.serve_forever, daemon=True).start()

        self.merchant = ThreadingHTTPServer(("127.0.0.1", 0), LoginMerchant)
        self.merchant.logins = []
        self.m_base = f"http://127.0.0.1:{self.merchant.server_port}"
        threading.Thread(target=self.merchant.serve_forever, daemon=True).start()

    def tearDown(self):
        self.portal.shutdown()
        self.portal.server_close()
        self.merchant.shutdown()
        self.merchant.server_close()
        self.tmp.cleanup()

    def test_multicard_portal_and_auth(self):
        # Unauthenticated request must fail
        with self.assertRaises(urllib.error.HTTPError) as cm:
            urllib.request.urlopen(f"http://127.0.0.1:{self.port}/api/cards")
        self.assertEqual(cm.exception.code, 403)

        # Add 2 cards
        c1 = _api(self.port, self.token, "/api/cards", "POST", {
            "label": "Personal Visa", "cardholder": "Alex", "pan": "4242424242424242",
            "expiry": "09/29", "cvv": "111", "set_default": True,
        })
        c2 = _api(self.port, self.token, "/api/cards", "POST", {
            "label": "Work MC", "cardholder": "Alex Corp", "pan": "5555555555554444",
            "expiry": "11/30", "cvv": "222", "set_default": False,
        })
        cards = _api(self.port, self.token, "/api/cards")["cards"]
        self.assertEqual(len(cards), 2)
        self.assertTrue(next(c for c in cards if c["id"] == c1["card"]["id"])["is_default"])

        # Switch default to card 2
        _api(self.port, self.token, f"/api/cards/{c2['card']['id']}/default", "POST", {})
        ov = _api(self.port, self.token, "/api/overview")
        self.assertEqual(ov["vault"]["default_card"]["last4"], "4444")

        # Update label & reveal works locally only
        _api(self.port, self.token, f"/api/cards/{c2['card']['id']}/update", "POST", {"label": "Travel MC"})
        rev = _api(self.port, self.token, f"/api/cards/{c2['card']['id']}/reveal")["card"]
        self.assertEqual(rev["label"], "Travel MC")
        self.assertEqual(rev["pan"], "5555555555554444")

        # Delete card 1 -> card 2 remains default
        _api(self.port, self.token, f"/api/cards/{c1['card']['id']}/delete", "POST", {})
        cards_after = _api(self.port, self.token, "/api/cards")["cards"]
        self.assertEqual(len(cards_after), 1)
        self.assertTrue(cards_after[0]["is_default"])

        # Path traversal blocked on screenshots
        with self.assertRaises(urllib.error.HTTPError) as cm2:
            urllib.request.urlopen(f"http://127.0.0.1:{self.port}/api/screenshot/../vault.bin?t={self.token}")
        self.assertIn(cm2.exception.code, (400, 404))

    async def test_live_handover_and_history_screenshots(self):
        if not Path(OBSCURA_BIN).is_file():
            self.skipTest("obscura.exe not found")

        _api(self.port, self.token, "/api/cards", "POST", {
            "label": "Test Visa", "pan": "4242424242424242", "expiry": "09/29", "cvv": "123", "set_default": True,
        })

        params = StdioServerParameters(
            command=str(ROOT / ".venv" / "Scripts" / "python.exe"),
            args=["-X", "utf8", str(ROOT / "start_mcp.py")],
            env={
                "OBSCURA_BIN": OBSCURA_BIN,
                "RELAY_ALLOW_LOCALHOST": "1",
                "RELAY_VAULT_DIR": str(self.vault_dir),
            },
        )
        async with stdio_client(params) as io, ClientSession(*io) as s:
            await s.initialize()

            # Navigate and request handover on login page
            ho = _extract(await s.call_tool("request_handover", {
                "reason": "Merchant asks for login",
                "url": f"{self.m_base}/login",
            }))
            self.assertTrue(ho["handover_active"])

            # Agent MUST be locked out while handover is active
            snap = _extract(await s.call_tool("browser_snapshot", {}))
            self.assertEqual(snap.get("error"), "handover_active")
            shot_res = await s.call_tool("browser_screenshot", {})
            self.assertIn("handover_active", shot_res.content[0].text)

            # Admin Portal sees live handover, screenshot & login controls
            st = _api(self.port, self.token, "/api/handover/state")
            self.assertTrue(st["connected"])
            self.assertTrue(st["handover_active"])

            ho_shot = _api(self.port, self.token, "/api/handover/screenshot")
            self.assertTrue(len(ho_shot.get("png_b64", "")) > 100)

            ctrl = _api(self.port, self.token, "/api/handover/controls")
            inputs = {i["label"]: i["selector"] for i in ctrl["inputs"]}
            btn_sel = ctrl["buttons"][0]["selector"]
            self.assertIn("Email", inputs)
            self.assertIn("Password", inputs)

            # User fills credentials privately via Admin Portal
            _api(self.port, self.token, "/api/handover/fill", "POST", {"selector": inputs["Email"], "value": "owner@example.com"})
            _api(self.port, self.token, "/api/handover/fill", "POST", {"selector": inputs["Password"], "value": "SuperSecretPw!9"})
            _api(self.port, self.token, "/api/handover/click", "POST", {"selector": btn_sel})
            self.assertEqual(self.merchant.logins[-1]["email"], "owner@example.com")
            self.assertEqual(self.merchant.logins[-1]["password"], "SuperSecretPw!9")

            # Resume agent
            _api(self.port, self.token, "/api/handover/resume", "POST", {})
            hs = _extract(await s.call_tool("handover_status", {}))
            self.assertFalse(hs["handover_active"])
            self.assertEqual(hs["status"], "resumed")

            # Agent can now read the authenticated page!
            after = await s.call_tool("browser_snapshot", {})
            self.assertIn("owner@example.com", after.content[0].text)

            # Verify activity history recorded events, screenshots, AND NEVER logged the password!
            hist = _api(self.port, self.token, "/api/history")
            events = hist["events"]
            self.assertTrue(len(events) >= 5)
            self.assertTrue(hist["stats"]["screenshot_count"] >= 1)
            hist_blob = json.dumps(events)
            self.assertNotIn("SuperSecretPw!9", hist_blob)

            # Verify screenshot endpoint returns valid PNG bytes
            shot_name = next(e["screenshot"] for e in events if e.get("screenshot"))
            with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/api/screenshot/{shot_name}?t={self.token}") as r:
                png = r.read()
                self.assertTrue(png.startswith(b"\x89PNG\r\n\x1a\n"))

    async def test_modal_continue_and_click_at(self):
        if not Path(OBSCURA_BIN).is_file():
            self.skipTest("obscura.exe not found")

        adds = "".join("<button onclick='void(0)'>ADD</button>" for _ in range(30))
        modal_html = (
            f"<!doctype html><html><body style='margin:0'><div>{adds}</div>"
            "<div role='dialog' aria-modal='true' style='position:fixed;top:150px;left:350px;width:420px;height:280px;background:#fff;padding:24px;'>"
            "<input id='phone' type='tel' placeholder='Enter Phone Number'>"
            "<button id='cont' onclick=\"document.getElementById('status').textContent='OTP_SENT:' + document.getElementById('phone').value\">Continue</button>"
            "<div id='status'>waiting</div></div></body></html>"
        )

        class ModalHandler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass
            def do_GET(self):
                raw = modal_html.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        ms = ThreadingHTTPServer(("127.0.0.1", 0), ModalHandler)
        threading.Thread(target=ms.serve_forever, daemon=True).start()
        params = StdioServerParameters(
            command=str(ROOT / ".venv" / "Scripts" / "python.exe"),
            args=["-X", "utf8", str(ROOT / "start_mcp.py")],
            env={
                "OBSCURA_BIN": OBSCURA_BIN,
                "RELAY_ALLOW_LOCALHOST": "1",
                "RELAY_VAULT_DIR": str(self.vault_dir),
            },
        )
        try:
            async with stdio_client(params) as io, ClientSession(*io) as s:
                await s.initialize()
                await s.call_tool("browser_navigate", {"url": f"http://127.0.0.1:{ms.server_port}/"})
                ctrl = _api(self.port, self.token, "/api/handover/controls")
                self.assertTrue(ctrl["has_modal"])
                self.assertTrue(ctrl["inputs"][0]["in_modal"])
                self.assertIn("Continue", ctrl["buttons"][0]["text"])
                _api(self.port, self.token, "/api/handover/fill", "POST", {
                    "selector": ctrl["inputs"][0]["selector"],
                    "value": "9876543210",
                })
                _api(self.port, self.token, "/api/handover/click", "POST", {
                    "selector": ctrl["buttons"][0]["selector"],
                })
                snap = (await s.call_tool("browser_snapshot", {})).content[0].text
                self.assertIn("OTP_SENT:9876543210", snap)
                res = _api(self.port, self.token, "/api/handover/click_at", "POST", {"nx": 0.44, "ny": 0.25})
                self.assertTrue(res["ok"])
        finally:
            ms.shutdown()
            ms.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
