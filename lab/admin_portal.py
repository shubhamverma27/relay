"""Local Relay Admin Portal server (stdlib only — works with system Python or venv).

Serves a modern local web UI on 127.0.0.1 for:
- Multi-card wallet management (add, edit, reveal locally, delete, set default)
- Guardrail & debug settings
- Activity history viewer with full scrubbed request/response JSON and screenshots
- Live Handover console for merchant logins, OTP, 3DS, and cookie import
"""
from __future__ import annotations

import json
import os
import secrets
import sys
import urllib.error
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Optional

LAB_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(LAB_DIR))

from history_store import HistoryStore
from token_proxy import DetokenizingProxy, ProxiedBrowserSession, TokenStore, ensure_local_ca
from vault_store import VaultStore

UI_PATH = LAB_DIR / "admin_ui.html"
DEFAULT_PORT = int(os.getenv("RELAY_ADMIN_PORT", "8787"))


class PortalContext:
    def __init__(self, vault_dir: Optional[Path] = None, token: Optional[str] = None):
        self.vault = VaultStore(vault_dir)
        self.history = HistoryStore(self.vault.dir)
        self.tokens = TokenStore(self.vault)
        self.proxied_browser = ProxiedBrowserSession(self.vault.dir)
        self.bridge_path = self.vault.dir / "bridge.json"
        self.token_path = self.vault.dir / "admin_token"
        self.token = token or self._load_or_create_token()
        self.proxy: Optional[DetokenizingProxy] = None

    def sync_proxy(self) -> Optional[str]:
        """Keep the local proxy running whenever Flow B is enabled and port isn't already taken by MCP."""
        s = self.vault.load_settings()
        flow = s.get("checkout_flow", "obscura_inject")
        port = int(s.get("proxy_port", 8888) or 8888)
        if flow not in ("token_proxy", "both"):
            if self.proxy:
                self.proxy.stop()
                self.proxy = None
            return None
        if self.proxy and self.proxy.port:
            return self.proxy.url
        # Don't collide if MCP process is already listening on proxy_port.
        import socket
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.settimeout(0.2)
            if probe.connect_ex(("127.0.0.1", port)) == 0:
                return f"http://127.0.0.1:{port}"
        try:
            ensure_local_ca(self.vault.dir)
        except Exception:
            pass

        def _on_proxy_event(ev: dict) -> None:
            self.history.record(
                tool="proxy_detokenize",
                args={"token_id": ev.get("token_id"), "origin": ev.get("origin") or ev.get("attempted_origin")},
                response=ev,
                status="paid" if ev.get("status") == "detokenized" else "blocked",
                duration_ms=0,
                origin=ev.get("origin") or ev.get("attempted_origin") or "",
                max_events=int(self.vault.load_settings().get("max_history_events", 300)),
            )

        self.proxy = DetokenizingProxy(self.tokens, port=port, on_event=_on_proxy_event)
        return self.proxy.start()

    def _load_or_create_token(self) -> str:
        try:
            if self.token_path.is_file():
                existing = self.token_path.read_text(encoding="utf-8").strip()
                if len(existing) >= 24:
                    return existing
        except Exception:
            pass
        tok = secrets.token_urlsafe(24)
        try:
            self.vault._ensure_dir()
            with os.fdopen(
                os.open(str(self.token_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600),
                "w",
                encoding="utf-8",
            ) as f:
                f.write(tok)
        except Exception:
            pass
        return tok

    def _read_bridge(self) -> Optional[dict]:
        if not self.bridge_path.is_file():
            return None
        try:
            data = json.loads(self.bridge_path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("port") and data.get("token"):
                return data
        except Exception:
            pass
        return None

    def call_bridge(self, method: str, path: str, body: Optional[dict] = None, timeout: int = 20) -> tuple[int, dict]:
        bridge = self._read_bridge()
        if not bridge:
            return 200, {"connected": False, "error": "Relay MCP server is not currently running."}
        url = f"http://127.0.0.1:{int(bridge['port'])}{path}"
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {
            "Authorization": f"Bearer {bridge['token']}",
            "Content-Type": "application/json",
        }
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            try:
                return exc.code, json.loads(exc.read().decode("utf-8"))
            except Exception:
                return exc.code, {"connected": False, "error": str(exc)}
        except Exception:
            return 200, {"connected": False, "error": "Relay MCP bridge unreachable (restart ChatGPT Desktop plugin)."}


def make_handler(ctx: PortalContext):
    class AdminHandler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _send(self, payload: Any, code: int = 200, mime: str = "application/json") -> None:
            body = payload if isinstance(payload, bytes) else json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", mime)
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _host_ok(self) -> bool:
            port = self.server.server_port
            return self.headers.get("Host") in (f"127.0.0.1:{port}", f"localhost:{port}")

        def _auth_ok(self) -> bool:
            if not self._host_ok():
                return False
            port = self.server.server_port
            origin = self.headers.get("Origin")
            if origin and origin not in (f"http://127.0.0.1:{port}", f"http://localhost:{port}"):
                return False
            auth = self.headers.get("Authorization", "")
            return auth == f"Bearer {ctx.token}"

        def _read_json(self) -> dict:
            n = int(self.headers.get("Content-Length", "0"))
            if n <= 0:
                return {}
            if n > 2_000_000:
                raise ValueError("Request body too large.")
            return json.loads(self.rfile.read(n).decode("utf-8"))

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            if path == "/":
                if not self._host_ok():
                    return self._send({"error": "bad host"}, 403)
                html = UI_PATH.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header(
                    "Content-Security-Policy",
                    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                    "connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'",
                )
                self.send_header("Content-Length", str(len(html)))
                self.end_headers()
                self.wfile.write(html)
                return

            # Screenshots support ?t=<token> so <img> tags load cleanly while staying auth-gated.
            if path.startswith("/api/screenshot/"):
                if not self._host_ok():
                    return self._send({"error": "forbidden"}, 403)
                query = self.path.split("?", 1)[1] if "?" in self.path else ""
                q_tok = ""
                for part in query.split("&"):
                    if part.startswith("t="):
                        q_tok = part[2:]
                auth_ok = self.headers.get("Authorization") == f"Bearer {ctx.token}" or q_tok == ctx.token
                if not auth_ok:
                    return self._send({"error": "unauthorized"}, 403)
                filename = path.split("/api/screenshot/", 1)[1]
                shot_path = ctx.history.screenshot_path(filename)
                if not shot_path:
                    return self._send({"error": "not found"}, 404)
                return self._send(shot_path.read_bytes(), 200, "image/png")

            if path == "/api/proxy_ca.pem":
                if not self._host_ok():
                    return self._send({"error": "forbidden"}, 403)
                query = self.path.split("?", 1)[1] if "?" in self.path else ""
                q_tok = ""
                for part in query.split("&"):
                    if part.startswith("t="):
                        q_tok = part[2:]
                auth_ok = self.headers.get("Authorization") == f"Bearer {ctx.token}" or q_tok == ctx.token
                if not auth_ok:
                    return self._send({"error": "unauthorized"}, 403)
                ca = ensure_local_ca(ctx.vault.dir)
                return self._send(Path(ca["cert_path"]).read_bytes(), 200, "application/x-pem-file")

            if not self._auth_ok():
                return self._send({"error": "unauthorized"}, 403)

            if path == "/api/overview":
                _, bridge_state = ctx.call_bridge("GET", "/state", timeout=3)
                return self._send({
                    "vault": ctx.vault.public_status(),
                    "cards": ctx.vault.list_cards_public(),
                    "settings": ctx.vault.load_settings(),
                    "history_stats": ctx.history.stats(),
                    "bridge": bridge_state,
                })
            if path == "/api/cards":
                return self._send({"cards": ctx.vault.list_cards_public()})
            if path.startswith("/api/cards/") and path.endswith("/reveal"):
                card_id = path.split("/api/cards/", 1)[1].rsplit("/reveal", 1)[0]
                card = ctx.vault.get_card_for_local_edit(card_id)
                if not card:
                    return self._send({"error": "Card not found."}, 404)
                return self._send({"card": card})
            if path == "/api/settings":
                return self._send({"settings": ctx.vault.load_settings()})
            if path == "/api/tokens":
                ca_exists = (ctx.vault.dir / "proxy_ca.pem").is_file()
                ca_info = ensure_local_ca(ctx.vault.dir) if ca_exists else None
                return self._send({
                    "tokens": ctx.tokens.list_public(),
                    "ca": ca_info,
                    "checkout_flow": ctx.vault.load_settings().get("checkout_flow", "obscura_inject"),
                    "proxy_port": ctx.vault.load_settings().get("proxy_port", 8888),
                    "proxied_browser": ctx.proxied_browser.status(),
                })
            if path == "/api/history":
                return self._send({
                    "events": ctx.history.list_events(limit=250),
                    "stats": ctx.history.stats(),
                })
            if path == "/api/handover/state":
                code, data = ctx.call_bridge("GET", "/state", timeout=5)
                return self._send(data, code)
            if path == "/api/handover/screenshot":
                code, data = ctx.call_bridge("GET", "/screenshot", timeout=20)
                return self._send(data, code)
            if path == "/api/handover/controls":
                code, data = ctx.call_bridge("GET", "/controls", timeout=15)
                return self._send(data, code)
            return self._send({"error": "not found"}, 404)

        def do_POST(self):
            if not self._auth_ok():
                return self._send({"error": "unauthorized"}, 403)
            path = self.path.split("?", 1)[0]
            try:
                body = self._read_json()
                if path == "/api/cards":
                    card = ctx.vault.add_card(
                        pan=body.get("pan", ""),
                        expiry=body.get("expiry", ""),
                        cvv=body.get("cvv", ""),
                        cardholder=body.get("cardholder", ""),
                        label=body.get("label", ""),
                        set_default=bool(body.get("set_default", True)),
                    )
                    return self._send({"card": card, "cards": ctx.vault.list_cards_public()})
                if path.startswith("/api/cards/") and path.endswith("/default"):
                    card_id = path.split("/api/cards/", 1)[1].rsplit("/default", 1)[0]
                    card = ctx.vault.set_default_card(card_id)
                    return self._send({"card": card, "cards": ctx.vault.list_cards_public()})
                if path.startswith("/api/cards/") and path.endswith("/update"):
                    card_id = path.split("/api/cards/", 1)[1].rsplit("/update", 1)[0]
                    card = ctx.vault.update_card(
                        card_id=card_id,
                        label=body.get("label"),
                        cardholder=body.get("cardholder"),
                        pan=body.get("pan"),
                        expiry=body.get("expiry"),
                        cvv=body.get("cvv"),
                        set_default=bool(body.get("set_default", False)),
                    )
                    return self._send({"card": card, "cards": ctx.vault.list_cards_public()})
                if path.startswith("/api/cards/") and path.endswith("/delete"):
                    card_id = path.split("/api/cards/", 1)[1].rsplit("/delete", 1)[0]
                    ctx.vault.delete_card(card_id)
                    return self._send({"ok": True, "cards": ctx.vault.list_cards_public()})
                if path == "/api/settings":
                    settings = ctx.vault.save_settings(body)
                    ctx.sync_proxy()
                    return self._send({"settings": settings, "vault": ctx.vault.public_status()})
                if path == "/api/tokens/revoke":
                    ok = ctx.tokens.revoke(str(body.get("token_id") or ""))
                    return self._send({"revoked": ok, "tokens": ctx.tokens.list_public()})
                if path == "/api/tokens/init_ca":
                    return self._send({"ca": ensure_local_ca(ctx.vault.dir)})
                if path == "/api/tokens/launch_browser":
                    proxy_url = ctx.sync_proxy() or f"http://127.0.0.1:{ctx.vault.load_settings().get('proxy_port', 8888)}"
                    url = str(body.get("url") or "https://www.flipkart.com")
                    return self._send(ctx.proxied_browser.launch(url=url, proxy_url=proxy_url))
                if path == "/api/tokens/close_browser":
                    return self._send(ctx.proxied_browser.close())
                if path == "/api/history/clear":
                    ctx.history.clear()
                    return self._send({"ok": True, "stats": ctx.history.stats()})
                if path.startswith("/api/handover/"):
                    sub = "/" + path.split("/api/handover/", 1)[1]
                    code, data = ctx.call_bridge("POST", sub, body, timeout=30)
                    return self._send(data, code)
                if path == "/api/open_external":
                    url = str(body.get("url") or "").strip()
                    if not (url.startswith("https://") or url.startswith("http://127.0.0.1") or url.startswith("http://localhost")):
                        raise ValueError("Only HTTPS or localhost URLs allowed.")
                    webbrowser.open(url)
                    return self._send({"ok": True})
                return self._send({"error": "not found"}, 404)
            except Exception as exc:
                return self._send({"error": str(exc)}, 400)

    return AdminHandler


def create_server(vault_dir: Optional[Path] = None, port: int = DEFAULT_PORT) -> tuple[ThreadingHTTPServer, PortalContext]:
    ctx = PortalContext(vault_dir=vault_dir)
    handler = make_handler(ctx)
    try:
        server = ThreadingHTTPServer(("127.0.0.1", port), handler)
    except OSError:
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    return server, ctx


def existing_portal_url(port: int = DEFAULT_PORT, vault_dir: Optional[Path] = None) -> Optional[str]:
    """Return the URL of an already-running local Admin Portal, or None."""
    ctx = PortalContext(vault_dir=vault_dir)
    if not ctx.token_path.is_file():
        return None
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/api/cards",
        headers={"Authorization": f"Bearer {ctx.token}"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=1.5) as resp:
            if resp.status == 200:
                return f"http://127.0.0.1:{port}/#{ctx.token}"
    except Exception:
        pass
    return None


def main(open_browser: bool = True) -> None:
    already = existing_portal_url()
    if already:
        print(f"Relay Admin Portal already running at: {already}")
        if open_browser:
            webbrowser.open(already)
        return
    server, ctx = create_server()
    ctx.sync_proxy()
    url = f"http://127.0.0.1:{server.server_port}/#{ctx.token}"
    print(f"Relay Admin Portal running at: {url}")
    print("Keep this window open while using the portal. Press Ctrl+C to stop.")
    if open_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main(open_browser="--no-browser" not in sys.argv)
