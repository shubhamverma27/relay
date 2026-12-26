"""End-to-end tests for Relay VaultStore, Redactor, and live Obscura MCP proxy."""
from __future__ import annotations

import asyncio
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

LAB = Path(__file__).resolve().parent
ROOT = LAB.parent
sys.path.insert(0, str(LAB))

from redact import looks_like_card_number, scrub_text
from vault_store import VaultStore

OBSCURA_BIN = os.getenv("OBSCURA_BIN") or shutil.which("obscura") or ""
TEST_PAN = "4242424242424242"
TEST_EXP = "09/29"
TEST_CVV = "847"
TEST_HOLDER = "Alex Test"


class MockMerchant(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _html(self, body: str, status: int = 200):
        raw = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.path == "/inr":
            self._html("""<!doctype html><title>INR Shop</title>
            <main>
              <div class="product-title">Wireless Mouse</div>
              <p>Order Total: <span id="order_total">₹499.00</span></p>
              <form method="post" action="/pay-inr">
                <label>Name on card <input name="holder" autocomplete="cc-name"></label>
                <label>Card number <input name="number" autocomplete="cc-number"></label>
                <label>Expiry <input name="expiry" autocomplete="cc-exp" placeholder="MM/YY"></label>
                <label>CVV <input name="cvv" autocomplete="cc-csc" type="password"></label>
                <button type="submit">Pay ₹499.00</button>
              </form>
            </main>""")
        elif self.path == "/usd-split":
            months = "".join(f'<option value="{m:02d}">{m:02d}</option>' for m in range(1, 13))
            years = "".join(f'<option value="{y}">{y}</option>' for y in range(2025, 2033))
            self._html(f"""<!doctype html><title>USD Store</title>
            <main>
              <h2 class="item-name">Annual Pro Plan</h2>
              <p class="total-amount">Total: $29.00</p>
              <form method="post" action="/pay-usd">
                <label>Card number <input id="cc" name="card_number" value="0000111122223333"></label>
                <label>Expiry Month <select id="exp_m" name="exp_month">{months}</select></label>
                <label>Expiry Year <select id="exp_y" name="exp_year">{years}</select></label>
                <label>Security Code <input id="cvc" name="cvc" value="000" type="password"></label>
                <button type="submit">Place Order</button>
              </form>
            </main>""")
        elif self.path == "/amazon-order":
            self._html("""<!doctype html><title>Order Placed</title>
            <main>
              <h1>✓ Order placed, thank you!</h1>
              <p>Order # 403-7647841-2449889</p>
              <p>Paid with Card •••• 4242</p>
              <p>Atomic Habits × 1 ₹499.00</p>
            </main>""")
        elif self.path == "/challenge":
            self._html("""<!doctype html><title>Bank Check</title>
            <main>
              <p>Total: ₹100.00</p>
              <form method="post" action="/pay-challenge">
                <label>Card number <input name="number" autocomplete="cc-number"></label>
                <label>Expiry <input name="expiry" autocomplete="cc-exp" placeholder="MM/YYYY"></label>
                <label>CVV <input name="cvv" autocomplete="cc-csc"></label>
                <button type="submit">Pay Now</button>
              </form>
            </main>""")
        elif self.path == "/iframe":
            self._html("""<!doctype html><title>Stripe Shop</title>
            <main>
              <p>Total: $15.00</p>
              <iframe src="about:blank" name="https://js.stripe.com/v3/elements-inner-card-123.html" title="Secure card payment input frame"></iframe>
              <button type="button">Pay $15.00</button>
            </main>""")
        else:
            self._html("Not found", 404)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(n).decode("utf-8")
        data = {k: v[0] for k, v in parse_qs(body).items()}
        self.server.received.append({"path": self.path, "data": data})
        if self.path == "/pay-challenge":
            self._html("<!doctype html><title>Verify</title><h1>3D Secure OTP verification required</h1><p>Enter the code sent to your phone.</p>")
        else:
            self._html("<!doctype html><title>Receipt</title><h1>Thank you for your order!</h1><p>Payment successful. Receipt #1042</p>")


def _extract(res) -> dict:
    if res.structuredContent:
        d = res.structuredContent
        val = d.get("result", d)
        if isinstance(val, str):
            try:
                return json.loads(val)
            except Exception:
                return {"raw": val}
        return val
    text = res.content[0].text
    try:
        return json.loads(text)
    except Exception:
        return {"raw": text}


def _assert_no_secrets(obj, label: str = ""):
    blob = json.dumps(obj) if not isinstance(obj, str) else obj
    for secret in (TEST_PAN, "4242 4242", TEST_EXP, "09/2029", TEST_CVV):
        if secret in blob:
            raise AssertionError(f"Secret leaked in {label}: {secret!r} found in {blob[:400]}")


class RelayEndToEndTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.vault_dir = Path(self.tmp.name)
        self.vault = VaultStore(self.vault_dir)
        self.vault.save_default_card(
            pan=TEST_PAN,
            expiry=TEST_EXP,
            cvv=TEST_CVV,
            cardholder=TEST_HOLDER,
            label="Test Visa",
        )
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), MockMerchant)
        self.httpd.received = []
        self.base = f"http://127.0.0.1:{self.httpd.server_port}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.tmp.cleanup()

    def test_vault_and_redaction(self):
        st = self.vault.public_status()
        self.assertTrue(st["configured"])
        self.assertEqual(st["default_card"]["brand"], "Visa")
        self.assertEqual(st["default_card"]["last4"], "4242")
        _assert_no_secrets(st, "vault.public_status")

        card = self.vault.get_default_card()
        sample = f"card={TEST_PAN} spaced=4242 4242 4242 4242 exp={TEST_EXP} cvv={TEST_CVV}"
        clean = scrub_text(sample, card)
        _assert_no_secrets(clean, "scrub_text")
        self.assertTrue(looks_like_card_number("4242-4242-4242-4242"))
        self.assertFalse(looks_like_card_number("499.00"))

    async def test_live_obscura_flows(self):
        if not Path(OBSCURA_BIN).is_file():
            self.skipTest("obscura.exe not found")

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

            # 1. engine_status
            st = _extract(await s.call_tool("engine_status", {}))
            self.assertEqual(st["engine"], "obscura-mcp")
            self.assertTrue(st["vault"]["configured"])
            _assert_no_secrets(st, "engine_status")

            # 2. INR combined MM/YY auto-submit
            await s.call_tool("browser_navigate", {"url": f"{self.base}/inr"})
            insp = _extract(await s.call_tool("checkout_inspect", {}))
            self.assertEqual(insp["currency"], "INR")
            self.assertEqual(insp["amount"], 499.0)
            self.assertEqual(insp["expiry_mode"], "combined")

            # Guardrail: direct card input blocked
            blocked_num = _extract(await s.call_tool("browser_fill", {"selector": "input[name='number']", "value": "hello"}))
            self.assertEqual(blocked_num.get("error"), "payment_field_protected")
            blocked_pan = _extract(await s.call_tool("browser_fill", {"selector": "input[name='holder']", "value": TEST_PAN}))
            self.assertEqual(blocked_pan.get("error"), "card_number_blocked")

            # Pre-fill screenshot works (optional depending on build)
            pre_shot = await s.call_tool("browser_screenshot", {})
            self.assertFalse(pre_shot.isError)

            # One-shot auto-pay!
            pay = _extract(await s.call_tool("payment_pay", {}))
            print("INR PAY:", pay)
            _assert_no_secrets(pay, "inr payment_pay")
            self.assertEqual(pay["state"], "paid")
            self.assertTrue(pay["merchant_submitted"])
            self.assertEqual(pay["last4"], "4242")
            self.assertEqual(len(self.httpd.received), 1)
            rec = self.httpd.received[-1]["data"]
            self.assertEqual(rec["number"], TEST_PAN)
            self.assertEqual(rec["expiry"], TEST_EXP)
            self.assertEqual(rec["cvv"], TEST_CVV)
            self.assertEqual(rec["holder"], TEST_HOLDER)

            # Hard post-fill lockout!
            locked_snap = _extract(await s.call_tool("browser_snapshot", {}))
            self.assertEqual(locked_snap.get("error"), "payment_locked")
            locked_shot = await s.call_tool("browser_screenshot", {})
            self.assertIn("payment_locked", locked_shot.content[0].text)

            # Reset unlocks cleanly
            await s.call_tool("payment_reset", {})

            # 3. USD split <select> MM/YYYY replacing pre-filled dummy values
            await s.call_tool("browser_navigate", {"url": f"{self.base}/usd-split"})
            insp2 = _extract(await s.call_tool("checkout_inspect", {}))
            self.assertEqual(insp2["currency"], "USD")
            self.assertEqual(insp2["amount"], 29.0)
            self.assertEqual(insp2["expiry_mode"], "split")

            pay2 = _extract(await s.call_tool("payment_pay", {}))
            print("USD SPLIT PAY:", pay2)
            _assert_no_secrets(pay2, "usd payment_pay")
            self.assertEqual(pay2["state"], "paid")
            rec2 = self.httpd.received[-1]["data"]
            self.assertEqual(rec2["card_number"], TEST_PAN)
            self.assertEqual(rec2["exp_month"], "09")
            self.assertEqual(rec2["exp_year"], "2029")
            self.assertEqual(rec2["cvc"], TEST_CVV)

            await s.call_tool("payment_reset", {})

            # 4. 3DS/OTP challenge detection
            await s.call_tool("browser_navigate", {"url": f"{self.base}/challenge"})
            pay3 = _extract(await s.call_tool("payment_pay", {}))
            print("CHALLENGE PAY:", pay3)
            _assert_no_secrets(pay3, "challenge payment_pay")
            self.assertEqual(pay3["state"], "challenge_required")
            self.assertEqual(self.httpd.received[-1]["data"]["expiry"], "09/2029")

            await s.call_tool("payment_reset", {})

            # 5. Cross-origin Stripe iframe detection
            await s.call_tool("browser_navigate", {"url": f"{self.base}/iframe"})
            pay4 = _extract(await s.call_tool("payment_pay", {}))
            print("IFRAME PAY:", pay4)
            self.assertEqual(pay4.get("error"), "iframe_checkout_not_supported")
            self.assertEqual(pay4["payment_iframes"][0]["provider"], "stripe")

            # 6. Spend cap enforcement
            self.vault.save_settings({"max_amount": 100.0})
            await s.call_tool("browser_navigate", {"url": f"{self.base}/inr"})
            pay5 = _extract(await s.call_tool("payment_pay", {}))
            print("LIMIT PAY:", pay5)
            self.assertEqual(pay5.get("error"), "amount_exceeds_limit")

            # 7. Dry run mode fills without submitting
            self.vault.save_settings({"max_amount": 0.0, "dry_run": True})
            before = len(self.httpd.received)
            pay6 = _extract(await s.call_tool("payment_pay", {}))
            print("DRY RUN PAY:", pay6)
            _assert_no_secrets(pay6, "dry_run payment_pay")
            self.assertEqual(pay6["state"], "filled_dry_run")
            self.assertFalse(pay6["merchant_submitted"])
            self.assertEqual(len(self.httpd.received), before)

            # 8. "Order placed, thank you!" receipt detection + live payment_status() refresh
            await s.call_tool("payment_reset", {})
            await s.call_tool("browser_navigate", {"url": f"{self.base}/amazon-order"})
            # Direct inspect test for receipt extraction
            insp_done = _extract(await s.call_tool("checkout_inspect", {}))
            print("ORDER DONE INSPECT:", insp_done.get("signals"), insp_done.get("receipt"))
            self.assertTrue(insp_done["signals"]["success"])
            self.assertEqual(insp_done["receipt"]["order_id"], "403-7647841-2449889")


if __name__ == "__main__":
    unittest.main(verbosity=2)
