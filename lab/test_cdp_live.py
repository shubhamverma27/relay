"""Live end-to-end test: Relay launches isolated Chrome via CDP, enters a one-time
synthetic token card, submits through the local detokenization proxy, verifies the
merchant receives the real card while the browser page response is scrubbed, and
cleans up the temporary Chrome profile.
"""
from __future__ import annotations

import base64
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

LAB = Path(__file__).resolve().parent
sys.path.insert(0, str(LAB))

from token_proxy import DetokenizingProxy, ProxiedBrowserSession, TokenStore, find_chromium_browser
from vault_store import VaultStore

REAL_PAN = "4242424242424242"
REAL_EXP = "09/29"
REAL_CVV = "847"


class MockShop(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        html = (
            b"<!doctype html><title>CDP Test Shop</title>"
            b"<form method='post' action='/pay'>"
            b"<input id='cc' name='card_number' autocomplete='cc-number'>"
            b"<input id='exp' name='expiry' autocomplete='cc-exp'>"
            b"<input id='cvv' name='cvv' autocomplete='cc-csc'>"
            b"<button id='pay' type='submit'>Pay 499</button>"
            b"</form>"
        )
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(html)))
        self.end_headers()
        self.wfile.write(html)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        data = {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode("utf-8")).items()}
        self.server.received.append(data)
        out = f"<h1>Order placed!</h1><p>Card: {data.get('card_number', '')}</p>".encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


class LiveChromeCDPTest(unittest.TestCase):
    def test_chrome_cdp_token_checkout(self):
        if not find_chromium_browser():
            self.skipTest("No Chromium browser installed")

        with tempfile.TemporaryDirectory() as td:
            vault = VaultStore(Path(td))
            vault.save_default_card(REAL_PAN, REAL_EXP, REAL_CVV, cardholder="Alex", label="Test")
            ts = TokenStore(vault)
            proxy = DetokenizingProxy(ts, port=0)
            proxy_url = proxy.start()

            shop = ThreadingHTTPServer(("127.0.0.1", 0), MockShop)
            shop.received = []
            threading.Thread(target=shop.serve_forever, daemon=True).start()
            origin = f"http://127.0.0.1:{shop.server_port}"

            sess = ProxiedBrowserSession(vault.dir)
            try:
                info = sess.launch(origin, proxy_url)
                self.assertTrue(info["automation_ready"])
                cdp = sess.get_cdp()

                # Wait briefly for initial page load
                snap = None
                for _ in range(15):
                    snap = cdp.snapshot()
                    if snap and snap.get("title") == "CDP Test Shop":
                        break
                    time.sleep(0.3)
                self.assertEqual(snap["title"], "CDP Test Shop")

                tok = ts.mint(origin)
                cdp.fill("#cc", tok["card_number"])
                cdp.fill("#exp", tok["expiry"])
                cdp.fill("#cvv", tok["cvv"])

                shot = base64.b64decode(cdp.screenshot_b64())
                self.assertTrue(shot.startswith(b"\x89PNG\r\n\x1a\n"))

                cdp.click("#pay")
                for _ in range(15):
                    if shop.received:
                        break
                    time.sleep(0.25)

                time.sleep(0.5)
                after = cdp.snapshot()
                self.assertEqual(len(shop.received), 1)
                self.assertEqual(shop.received[0]["card_number"], REAL_PAN)
                self.assertEqual(shop.received[0]["expiry"], REAL_EXP)
                self.assertEqual(shop.received[0]["cvv"], REAL_CVV)
                self.assertEqual(ts.list_public()[0]["status"], "used")
                self.assertNotIn(REAL_PAN, after["text"])
                print("PASS LIVE CHROME CDP:", shop.received[0]["card_number"][-4:], "TOKEN:", ts.list_public()[0]["status"])
            finally:
                sess.close()
                shop.shutdown()
                shop.server_close()
                proxy.stop()


if __name__ == "__main__":
    unittest.main(verbosity=2)
