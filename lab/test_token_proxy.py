"""Tests for Flow B: one-time synthetic token cards and local detokenization proxy."""
from __future__ import annotations

import json
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

LAB = Path(__file__).resolve().parent
sys.path.insert(0, str(LAB))

from token_proxy import (
    DetokenizingProxy,
    TokenStore,
    _mint_leaf_ssl_context,
    _origin_matches,
    build_proxied_browser_args,
    ensure_local_ca,
    find_chromium_browser,
)
from vault_store import VaultStore, luhn_ok

REAL_PAN = "4242424242424242"
REAL_EXP = "09/29"
REAL_CVV = "847"


class EchoMerchant(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(n).decode("utf-8")
        self.server.received.append({"path": self.path, "body": raw, "ct": self.headers.get("Content-Type", "")})
        # Intentionally echo the received body back to verify response scrubbing!
        resp = json.dumps({"ok": True, "echo": raw}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(resp)))
        self.end_headers()
        self.wfile.write(resp)


class TokenProxyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.vault = VaultStore(Path(self.tmp.name))
        self.vault.save_default_card(REAL_PAN, REAL_EXP, REAL_CVV, cardholder="Test User", label="Primary")
        self.tokens = TokenStore(self.vault)
        self.events = []
        self.proxy = DetokenizingProxy(self.tokens, port=0, on_event=lambda e: self.events.append(e))
        self.proxy_url = self.proxy.start()

        self.good_m = ThreadingHTTPServer(("127.0.0.1", 0), EchoMerchant)
        self.good_m.received = []
        self.good_origin = f"http://127.0.0.1:{self.good_m.server_port}"
        threading.Thread(target=self.good_m.serve_forever, daemon=True).start()

        self.evil_m = ThreadingHTTPServer(("127.0.0.1", 0), EchoMerchant)
        self.evil_m.received = []
        self.evil_origin = f"http://127.0.0.1:{self.evil_m.server_port}"
        threading.Thread(target=self.evil_m.serve_forever, daemon=True).start()

        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": self.proxy_url, "https": self.proxy_url})
        )

    def tearDown(self):
        self.proxy.stop()
        self.good_m.shutdown()
        self.good_m.server_close()
        self.evil_m.shutdown()
        self.evil_m.server_close()
        self.tmp.cleanup()

    def test_single_use_json_swap_and_response_scrub(self):
        tok = self.tokens.mint(self.good_origin, ttl_seconds=120, max_amount=500.0)
        self.assertTrue(luhn_ok(tok["card_number"]))
        self.assertNotEqual(tok["card_number"], REAL_PAN)

        payload = json.dumps({
            "card_number": tok["card_number"],
            "expiry": tok["expiry"],
            "cvv": tok["cvv"],
        }).encode("utf-8")
        req = urllib.request.Request(
            f"{self.good_origin}/pay",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self.opener.open(req, timeout=10) as r:
            body_text = r.read().decode("utf-8")

        # Merchant received REAL card!
        merchant_data = json.loads(self.good_m.received[-1]["body"])
        self.assertEqual(merchant_data["card_number"], REAL_PAN)
        self.assertEqual(merchant_data["expiry"], REAL_EXP)
        self.assertEqual(merchant_data["cvv"], REAL_CVV)

        # Agent/browser response was SCRUBBED of real PAN/expiry/CVV!
        self.assertNotIn(REAL_PAN, body_text)
        self.assertNotIn(REAL_EXP, body_text)
        self.assertNotIn(REAL_CVV, body_text)
        self.assertIn("[REDACTED]", body_text)

        # Token is now burned — second POST MUST NOT swap!
        req2 = urllib.request.Request(
            f"{self.good_origin}/pay",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self.opener.open(req2, timeout=10):
            pass
        self.assertEqual(json.loads(self.good_m.received[-1]["body"])["card_number"], tok["card_number"])
        self.assertEqual(self.tokens.list_public()[0]["status"], "used")

    def test_form_urlencoded_and_origin_block_and_revoke(self):
        # 1. Form-encoded swap on allowed origin
        tok1 = self.tokens.mint(self.good_origin)
        form = urllib.parse.urlencode({
            "number": tok1["card_number"],
            "expiry": tok1["expiry"],
            "cvv": tok1["cvv"],
        }).encode("utf-8")
        req = urllib.request.Request(
            f"{self.good_origin}/checkout",
            data=form,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        with self.opener.open(req, timeout=10):
            pass
        got = urllib.parse.parse_qs(self.good_m.received[-1]["body"])
        self.assertEqual(got["number"][0], REAL_PAN)
        self.assertEqual(got["cvv"][0], REAL_CVV)

        # 2. Sending active token to a DIFFERENT origin -> 403 blocked, zero leak!
        tok2 = self.tokens.mint(self.good_origin)
        bad_payload = json.dumps({"pan": tok2["card_number"], "cvv": tok2["cvv"]}).encode("utf-8")
        req_bad = urllib.request.Request(
            f"{self.evil_origin}/steal",
            data=bad_payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as cm:
            self.opener.open(req_bad, timeout=10)
        self.assertEqual(cm.exception.code, 403)
        self.assertEqual(len(self.evil_m.received), 0)

        # 3. Revoked token never swaps
        tok3 = self.tokens.mint(self.good_origin)
        self.assertTrue(self.tokens.revoke(tok3["token_id"]))
        self.assertEqual(next(t for t in self.tokens.list_public() if t["token_id"] == tok3["token_id"])["status"], "revoked")

    def test_local_ca_generation(self):
        ca = ensure_local_ca(self.vault.dir)
        self.assertTrue(Path(ca["cert_path"]).is_file())
        self.assertTrue(Path(ca["key_path"]).is_file())
        self.assertTrue(Path(ca["leaf_key_path"]).is_file())
        self.assertTrue(len(ca["spki_sha256_b64"]) >= 40)
        # Ensure leaf context builds cleanly for any hostname.
        ctx = _mint_leaf_ssl_context(self.vault.dir, "payments.merchant.example")
        self.assertIsNotNone(ctx)
        # Verify Chrome args builder includes all required scoped flags.
        args = build_proxied_browser_args(
            find_chromium_browser() or "chrome",
            str(self.vault.dir / "profile"),
            "http://127.0.0.1:8888",
            ca["spki_sha256_b64"],
            "https://merchant.example",
        )
        self.assertIn("--proxy-server=http://127.0.0.1:8888", args)
        self.assertIn("--proxy-bypass-list=<-loopback>", args)
        self.assertIn(f"--ignore-certificate-errors-spki-list={ca['spki_sha256_b64']}", args)
        self.assertEqual(args[-1], "https://merchant.example")

    def test_same_site_subdomain_matching(self):
        # Same-site sibling subdomains work on ANY merchant without hardcoding API hosts.
        self.assertTrue(_origin_matches("https://www.merchant.com", "https://www.merchant.com"))
        self.assertTrue(_origin_matches("https://www.merchant.com", "https://payments.merchant.com"))
        self.assertTrue(_origin_matches("https://www.merchant.com", "https://1.api.merchant.com"))
        self.assertTrue(_origin_matches("https://www.merchant.co.in", "https://pay.merchant.co.in"))
        # Cross-site phishing, suffix tricks, scheme downgrades, and localhost cross-port remain blocked.
        self.assertFalse(_origin_matches("https://www.merchant.com", "https://evil.com"))
        self.assertFalse(_origin_matches("https://www.merchant.com", "https://merchant.com.evil.com"))
        self.assertFalse(_origin_matches("https://www.merchant.co.in", "https://www.other.co.in"))
        self.assertFalse(_origin_matches("https://www.merchant.com", "http://payments.merchant.com"))
        self.assertFalse(_origin_matches("http://127.0.0.1:8001", "http://127.0.0.1:8002"))

    def test_preserve_bin_and_verify_without_cvv_does_not_burn(self):
        # Default token_preserve_bin=True preserves the public 6-digit BIN while randomizing the rest.
        tok = self.tokens.mint(self.good_origin)
        self.assertTrue(tok["card_number"].startswith(REAL_PAN[:6]))
        self.assertEqual(len(tok["card_number"]), len(REAL_PAN))
        self.assertNotEqual(tok["card_number"], REAL_PAN)
        self.assertTrue(luhn_ok(tok["card_number"]))

        # Pre-submit BIN/card verify call containing ONLY card_number (no CVV) MUST NOT swap or burn!
        verify_payload = json.dumps({"card_number": tok["card_number"]}).encode("utf-8")
        req_v = urllib.request.Request(
            f"{self.good_origin}/instrument/verify",
            data=verify_payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self.opener.open(req_v, timeout=10):
            pass
        self.assertEqual(json.loads(self.good_m.received[-1]["body"])["card_number"], tok["card_number"])
        self.assertEqual(self.tokens.list_public()[0]["status"], "active")

        # Subsequent real payment POST with CVV swaps cleanly and burns the token!
        pay_payload = json.dumps({
            "card_number": tok["card_number"],
            "expiry": tok["expiry"],
            "cvv": tok["cvv"],
        }).encode("utf-8")
        req_p = urllib.request.Request(
            f"{self.good_origin}/pay",
            data=pay_payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self.opener.open(req_p, timeout=10):
            pass
        self.assertEqual(json.loads(self.good_m.received[-1]["body"])["card_number"], REAL_PAN)
        self.assertEqual(self.tokens.list_public()[0]["status"], "used")

        # Opting out restores generic synthetic 4111 prefix.
        self.vault.save_settings({"token_preserve_bin": False})
        tok_no_bin = self.tokens.mint(self.good_origin)
        self.assertTrue(tok_no_bin["card_number"].startswith("4111"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
