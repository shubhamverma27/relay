"""Relay MCP proxy server wrapping Obscura browser with an encrypted multi-card vault,
activity history with debug screenshots, and human handover for logins / OTP / 3DS.

Design goals:
- Works on ANY HTTPS merchant (and localhost/127.0.0.1 for testing).
- Agent never sees raw card number, CVV, expiry, login passwords, or locked screenshots.
- Local encrypted vault (Windows DPAPI) with multi-card support and selectable default card.
- One-shot `payment_pay()` fills & masks the default card directly from the vault.
- `request_handover()` pauses the agent so the owner can log in or complete OTP/3DS
  inside the Relay Admin Portal without exposing credentials to the agent.
- All MCP request/response events (scrubbed) and debug screenshots are saved locally
  for inspection in the Admin Portal's Activity History page.
"""
from __future__ import annotations

import asyncio
import json
import os
import secrets
import threading
import time
from contextlib import asynccontextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Literal, Optional
from urllib.parse import urlsplit

from mcp.server.fastmcp import FastMCP
from mcp.types import ImageContent, TextContent, ToolAnnotations

from history_store import HistoryStore
from redact import looks_like_card_number, scrub_obj, scrub_text
from token_proxy import DetokenizingProxy, ProxiedBrowserSession, TokenStore, ensure_local_ca
from upstream import connect
from vault_store import CardRecord, VaultStore

SCAN_JS = Path(__file__).with_name("inspect_checkout.js").read_text(encoding="utf-8")
READONLY = ToolAnnotations(readOnlyHint=True)

_CHECK_PAYMENT_FIELD_JS = r"""(sel) => {
  try {
    const el = document.querySelector(sel);
    if (!el) return '';
    const ac = (el.getAttribute('autocomplete') || '').toLowerCase();
    const m = ac.match(/cc-(number|exp-month|exp-year|exp|csc|name)/);
    if (m) return m[0];
    const labels = Array.from(document.querySelectorAll('label'))
      .filter(l => (el.id && l.getAttribute('for') === el.id) || l.contains(el))
      .map(l => l.textContent).join(' ');
    const hints = [el.id, el.name, el.getAttribute('aria-label') || '',
      el.getAttribute('data-testid') || '', el.placeholder || '', labels]
      .join(' ').replace(/([a-z])([A-Z])/g, '$1 $2').replace(/[_-]+/g, ' ').toLowerCase();
    if (/\b(cvv2?|cvc2?|csc|cid|security code|card verification|verification code)\b/.test(hints)) return 'cc-csc';
    if (/\b(card (?:number|no|num)|cardnumber|cc\s*number|ccnum|credit card|debit card|pan)\b/.test(hints)) return 'cc-number';
    if (/\b(exp|expiry|expiration|valid\s*thru|mm\s*[/\-]?\s*yy)\b/.test(hints)) return 'cc-exp';
    return '';
  } catch { return ''; }
}"""

_MASK_AND_FILL_JS = """(payload) => {
  const { selectors, values } = payload;
  const setField = (el, val) => {
    if (!el) return false;
    el.focus && el.focus();
    const tag = el.tagName;
    if (tag === 'SELECT') {
      const target = String(val).trim();
      const targetNoZero = target.replace(/^0+/, '');
      const target2 = target.length === 4 ? target.slice(-2) : target;
      const target4 = target.length === 2 ? '20' + target : target;
      const opts = Array.from(el.options);
      const match = opts.find(o =>
        o.value === target || o.text.trim() === target ||
        o.value === targetNoZero || o.text.trim() === targetNoZero ||
        o.value === target2 || o.text.trim() === target2 ||
        o.value === target4 || o.text.trim() === target4 ||
        (targetNoZero && o.text.trim().startsWith(targetNoZero + ' ')) ||
        (target && o.text.trim().startsWith(target + ' '))
      );
      if (!match) return false;
      el.value = match.value;
    } else {
      const proto = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value');
      if (proto && proto.set) {
        proto.set.call(el, val);
      } else {
        el.value = val;
      }
      el.setAttribute('autocomplete', 'off');
      el.style.setProperty('-webkit-text-security', 'disc', 'important');
      el.style.setProperty('caret-color', 'transparent', 'important');
      el.style.setProperty('color', 'transparent', 'important');
      el.style.setProperty('text-shadow', '0 0 10px rgba(0,0,0,0.85)', 'important');
    }
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
    el.dispatchEvent(new Event('blur', { bubbles: true }));
    return true;
  };

  const results = {};
  for (const [k, sel] of Object.entries(selectors)) {
    if (k === 'submit' || !Object.prototype.hasOwnProperty.call(values, k)) continue;
    const el = document.querySelector(sel);
    results[k] = setField(el, values[k]);
  }
  return JSON.stringify(results);
}"""

_LIST_CONTROLS_JS = r"""(() => {
  const clean = s => (s || '').replace(/\s+/g, ' ').trim().slice(0, 80);
  const attr = (e, k) => e.getAttribute(k) || '';
  const visible = e => {
    if (!e || e.hidden || e.disabled || e.type === 'hidden') return false;
    try {
      const cs = getComputedStyle(e);
      if (cs.display === 'none' || cs.visibility === 'hidden' || parseFloat(cs.opacity) === 0) return false;
    } catch {}
    if (e.getBoundingClientRect) {
      const r = e.getBoundingClientRect();
      if (r.width === 0 || r.height === 0) return false;
    }
    return true;
  };
  const labels = Array.from(document.querySelectorAll('label'));
  const labelFor = e => {
    const l = labels.find(x => (e.id && attr(x, 'for') === e.id) || x.contains(e));
    return clean(l ? l.textContent : (attr(e, 'aria-label') || e.placeholder || e.name || e.id || ''));
  };
  const selector = e => {
    for (const k of ['id', 'name', 'data-testid', 'autocomplete']) {
      const v = attr(e, k);
      if (!v || !/^[A-Za-z0-9_:.[\] -]{1,120}$/.test(v)) continue;
      const sel = e.tagName.toLowerCase() + '[' + k + '="' + v + '"]';
      try { if (document.querySelectorAll(sel).length === 1) return sel; } catch {}
    }
    const path = [];
    let cur = e;
    while (cur && cur.tagName && cur.tagName !== 'HTML') {
      const name = cur.tagName.toLowerCase();
      if (!/^[a-z0-9-]+$/.test(name)) return '';
      let i = 1, n = cur;
      while ((n = n.previousElementSibling)) if (n.tagName === cur.tagName) i++;
      path.unshift(name + ':nth-of-type(' + i + ')');
      const full = path.join(' > ');
      try { if (document.querySelectorAll(full).length === 1) return full; } catch {}
      cur = cur.parentElement;
    }
    return '';
  };

  // Detect if a top-most modal/dialog is open so its inputs/buttons always come FIRST.
  const modalCandidates = Array.from(document.querySelectorAll(
    '[role="dialog"], [aria-modal="true"], dialog[open], [class*="modal"], [class*="Modal"], [class*="popup"], [class*="Popup"]'
  )).filter(e => {
    if (!visible(e)) return false;
    const r = e.getBoundingClientRect();
    return r.width >= 180 && r.height >= 120;
  });
  const activeModal = modalCandidates.length ? modalCandidates[modalCandidates.length - 1] : null;
  const inModal = e => activeModal && activeModal.contains(e);

  const allInputs = Array.from(document.querySelectorAll('input, textarea, select'))
    .filter(visible)
    .filter(e => !['submit', 'button', 'reset', 'image', 'file'].includes((e.type || '').toLowerCase()));
  allInputs.sort((a, b) => (inModal(b) ? 1 : 0) - (inModal(a) ? 1 : 0));

  const inputs = allInputs
    .slice(0, 20)
    .map(e => ({
      tag: e.tagName.toLowerCase(),
      type: (e.type || '').toLowerCase() || (e.tagName === 'SELECT' ? 'select' : 'text'),
      label: (inModal(e) ? '[Modal] ' : '') + (labelFor(e) || (e.type === 'password' ? 'Password' : 'Field')),
      selector: selector(e),
      in_modal: !!inModal(e),
      is_secret: (e.type || '').toLowerCase() === 'password' || /\b(pass|password|cvv|cvc|pin)\b/i.test(labelFor(e) + ' ' + e.name),
    }))
    .filter(x => x.selector);

  const rawButtons = Array.from(document.querySelectorAll('button, input[type="submit"], [role="button"], a'))
    .filter(visible)
    .filter(e => {
      if (e.tagName === 'A') {
        const t = clean(e.innerText || e.textContent);
        return t && /\b(sign in|log in|login|continue|next|verify|submit|otp|resend|skip|proceed|allow|accept)\b/i.test(t);
      }
      return true;
    });

  // Sort modal buttons and action words first; cap identical background labels (e.g., 20x "ADD").
  const actionRe = /\b(continue|next|submit|verify|confirm|sign in|log in|login|get otp|send otp|resend|proceed|done|apply|pay|checkout)\b/i;
  const score = e => {
    const t = clean(e.innerText || e.textContent || attr(e, 'aria-label') || attr(e, 'value'));
    return (inModal(e) ? 100 : 0) + (actionRe.test(t) ? 30 : 0);
  };
  rawButtons.sort((a, b) => score(b) - score(a));

  const seenCounts = {};
  const buttons = [];
  for (const e of rawButtons) {
    const text = clean(e.innerText || e.textContent || attr(e, 'aria-label') || attr(e, 'value')) || 'Button';
    const key = (inModal(e) ? 'M:' : 'P:') + text.toLowerCase();
    seenCounts[key] = (seenCounts[key] || 0) + 1;
    if (!inModal(e) && seenCounts[key] > 2) continue;
    const sel = selector(e);
    if (!sel) continue;
    buttons.push({
      text: (inModal(e) ? '★ ' : '') + text,
      selector: sel,
      tag: e.tagName.toLowerCase(),
      in_modal: !!inModal(e),
    });
    if (buttons.length >= 25) break;
  }

  return JSON.stringify({
    origin: location.origin,
    url: location.href.slice(0, 240),
    title: clean(document.title),
    has_modal: !!activeModal,
    inputs,
    buttons,
  });
})()"""

_FILL_REACT_JS = """(payload) => {
  const { selector, value } = payload;
  const el = document.querySelector(selector);
  if (!el) return JSON.stringify({ ok: false, error: 'Element not found' });
  el.focus && el.focus();
  if (el.tagName === 'SELECT') {
    el.value = value;
  } else {
    const proto = Object.getOwnPropertyDescriptor(
      el.tagName === 'TEXTAREA' ? window.HTMLTextAreaElement.prototype : window.HTMLInputElement.prototype,
      'value'
    );
    if (proto && proto.set) proto.set.call(el, value);
    else el.value = value;
  }
  el.dispatchEvent(new Event('input', { bubbles: true }));
  el.dispatchEvent(new Event('change', { bubbles: true }));
  el.dispatchEvent(new KeyboardEvent('keyup', { bubbles: true }));
  return JSON.stringify({ ok: true });
}"""

_CLICK_AT_JS = r"""(pt) => {
  const vw = window.innerWidth || document.documentElement.clientWidth || 1280;
  const vh = window.innerHeight || document.documentElement.clientHeight || 720;
  const x = Math.max(0, Math.min(vw - 1, Math.round(pt.nx * vw)));
  const y = Math.max(0, Math.min(vh - 1, Math.round(pt.ny * vh)));
  let el = document.elementFromPoint(x, y);
  if (!el) return JSON.stringify({ ok: false, error: 'No element at point', x, y });
  const clickable = el.closest('button, a, input, textarea, select, [role="button"], label') || el;
  const selector = (target) => {
    for (const k of ['id', 'name', 'data-testid', 'autocomplete']) {
      const v = target.getAttribute && target.getAttribute(k);
      if (!v || !/^[A-Za-z0-9_:.[\] -]{1,120}$/.test(v)) continue;
      const sel = target.tagName.toLowerCase() + '[' + k + '="' + v + '"]';
      try { if (document.querySelectorAll(sel).length === 1) return sel; } catch {}
    }
    const path = [];
    let cur = target;
    while (cur && cur.tagName && cur.tagName !== 'HTML') {
      const name = cur.tagName.toLowerCase();
      if (!/^[a-z0-9-]+$/.test(name)) return '';
      let i = 1, n = cur;
      while ((n = n.previousElementSibling)) if (n.tagName === cur.tagName) i++;
      path.unshift(name + ':nth-of-type(' + i + ')');
      const full = path.join(' > ');
      try { if (document.querySelectorAll(full).length === 1) return full; } catch {}
      cur = cur.parentElement;
    }
    return '';
  };
  clickable.focus && clickable.focus();
  const evOpts = { bubbles: true, cancelable: true, view: window, clientX: x, clientY: y };
  clickable.dispatchEvent(new MouseEvent('pointerdown', evOpts));
  clickable.dispatchEvent(new MouseEvent('mousedown', evOpts));
  clickable.dispatchEvent(new MouseEvent('pointerup', evOpts));
  clickable.dispatchEvent(new MouseEvent('mouseup', evOpts));
  clickable.dispatchEvent(new MouseEvent('click', evOpts));
  if (typeof clickable.click === 'function' && clickable.tagName !== 'INPUT') {
    try { clickable.click(); } catch {}
  }
  const tag = (clickable.tagName || '').toLowerCase();
  const type = (clickable.type || '').toLowerCase();
  const label = ((clickable.innerText || clickable.getAttribute('aria-label') || clickable.placeholder || clickable.name || '') + '').replace(/\s+/g, ' ').trim().slice(0, 60);
  const isInput = ['input', 'textarea'].includes(tag) && !['button', 'submit', 'checkbox', 'radio'].includes(type);
  return JSON.stringify({
    ok: true,
    x,
    y,
    vw,
    vh,
    tag,
    type,
    label,
    is_input: isInput,
    is_secret: type === 'password',
    selector: selector(clickable),
  });
}"""

_CLICK_SEL_JS = """(sel) => {
  const el = document.querySelector(sel);
  if (!el) return JSON.stringify({ ok: false, error: 'Element not found' });
  const r = el.getBoundingClientRect();
  const x = Math.round(r.left + r.width / 2);
  const y = Math.round(r.top + r.height / 2);
  el.scrollIntoView && el.scrollIntoView({ block: 'center' });
  el.focus && el.focus();
  const evOpts = { bubbles: true, cancelable: true, view: window, clientX: x, clientY: y };
  el.dispatchEvent(new MouseEvent('mousedown', evOpts));
  el.dispatchEvent(new MouseEvent('mouseup', evOpts));
  el.dispatchEvent(new MouseEvent('click', evOpts));
  if (typeof el.click === 'function') { try { el.click(); } catch {} }
  return JSON.stringify({ ok: true });
}"""


def _flow_guidance(flow: str, proxy_url: Optional[str]) -> str:
    if flow == "token_proxy":
        return (
            f"ACTIVE FLOW: token_proxy (built-in Chrome CDP automation + proxy {proxy_url or 'http://127.0.0.1:8888'}). "
            "Do NOT use payment_pay() or computer control! Operate Relay's isolated proxied Chrome directly: "
            "1) launch_proxied_browser(url), 2) chrome_snapshot / chrome_click / chrome_fill / chrome_type / "
            "chrome_press_key / chrome_scroll / chrome_screenshot, 3) issue_one_time_card(merchant_origin), "
            "4) chrome_fill the synthetic token card & click Pay (Relay's proxy swaps it in-flight), "
            "5) close_proxied_browser() when done."
        )
    if flow == "both":
        return (
            f"ACTIVE FLOW: both. Use either Flow A (browser_navigate -> checkout_inspect -> payment_pay in Obscura) "
            f"OR Flow B (launch_proxied_browser -> chrome_* CDP tools -> issue_one_time_card -> chrome_fill/click -> close_proxied_browser via {proxy_url or 'http://127.0.0.1:8888'}). "
            "No external computer-control plugin is needed for either flow."
        )
    return (
        "ACTIVE FLOW: obscura_inject (recommended). Use Relay's built-in Obscura tools "
        "(browser_navigate -> browser_snapshot/click/fill -> checkout_inspect -> payment_pay). "
        "Do NOT call issue_one_time_card() unless the user enables Flow B in Relay Portal → Guardrails."
    )


def _startup_instructions() -> str:
    try:
        vs = VaultStore()
        settings = vs.load_settings()
        flow = settings.get("checkout_flow", "obscura_inject")
        port = int(settings.get("proxy_port", 8888) or 8888)
        flow_line = _flow_guidance(flow, f"http://127.0.0.1:{port}" if flow in ("token_proxy", "both") else None)
    except Exception:
        flow_line = _flow_guidance("obscura_inject", None)
    return (
        "Relay is a privacy-preserving checkout MCP server backed by an encrypted local multi-card vault. "
        f"{flow_line} "
        "Always call engine_status() FIRST to confirm the current live checkout_flow (it can change anytime in the Admin Portal). "
        "For normal non-password flows like mobile number, email, name, shipping address, or user-shared OTP, "
        "enter them directly with browser_fill/browser_type and click Continue. "
        "Call request_handover(reason=...) ONLY when absolutely necessary (passwords, SSO/passkey, 3DS, CAPTCHA). "
        "NEVER ask the user for real card number, CVV, expiry, or account passwords in chat."
    )


def _validate_url(url: str, allow_localhost: bool = True) -> tuple[str, str]:
    p = urlsplit(url.strip())
    if not p.hostname or p.username is not None or any(c.isspace() or c == "\\" for c in url):
        raise ValueError("Invalid URL.")
    if p.scheme == "https":
        pass
    elif p.scheme == "http" and allow_localhost and p.hostname in ("127.0.0.1", "localhost"):
        pass
    else:
        raise ValueError("Only HTTPS URLs (or localhost for testing) are allowed.")
    return p.scheme + "://" + p.netloc, url.strip()


class RelayRuntime:
    def __init__(self, vault: Optional[VaultStore] = None):
        self.vault = vault or VaultStore()
        self.history = HistoryStore(self.vault.dir)
        self.tokens = TokenStore(self.vault)
        self.proxied_browser = ProxiedBrowserSession(self.vault.dir)
        self.proxy: Optional[DetokenizingProxy] = None
        self.bridge_path = self.vault.dir / "bridge.json"
        self.browser = None
        self.lock = asyncio.Lock()
        self.loop: Optional[asyncio.AbstractEventLoop] = None
        self.bridge_server: Optional[ThreadingHTTPServer] = None
        self.bridge_token = ""

        self.current_origin = ""
        self.current_url = ""
        self.payment_locked = False
        self.payment_state = "idle"
        self.last_origin = ""
        self.last_amount: Optional[float] = None
        self.last_currency: Optional[str] = None
        self.last_card_summary: Optional[dict] = None
        self.last_order_id: Optional[str] = None
        self.last_heading: Optional[str] = None
        self.last_message = ""
        self.active_card_ref: Optional[CardRecord] = None

        self.handover_active = False
        self.handover_status = "none"  # none | waiting | resumed | cancelled
        self.handover_reason = ""
        self.handover_started_at = ""

    def _scrub(self, text: str) -> str:
        card = self.active_card_ref
        if card is None and self.vault.has_card():
            try:
                card = self.vault.get_default_card()
            except Exception:
                card = None
        return scrub_text(text, card)

    def _scrub_obj(self, obj: Any) -> Any:
        card = self.active_card_ref
        if card is None and self.vault.has_card():
            try:
                card = self.vault.get_default_card()
            except Exception:
                card = None
        return scrub_obj(obj, card)

    def _blocked_error(self) -> Optional[dict]:
        if self.handover_active:
            return {
                "error": "handover_active",
                "message": (
                    "Handover is active — the user is completing login/verification privately "
                    "in the Relay Admin Portal. Do not read or interact with the page until "
                    "handover_status() reports handover is resumed."
                ),
                "handover_reason": self.handover_reason,
            }
        if self.payment_locked:
            return {
                "error": "payment_locked",
                "message": (
                    "Card details have been filled on this page. Raw page reads, DOM actions, "
                    "and screenshots are blocked to keep card credentials hidden from the agent. "
                    "Call payment_status() to check status, or payment_reset() / browser_navigate() "
                    "to close this page and continue."
                ),
                "payment_state": self.payment_state,
            }
        return None

    def _reset_state(self) -> None:
        self.current_origin = ""
        self.current_url = ""
        self.payment_locked = False
        self.payment_state = "idle"
        self.active_card_ref = None
        self.last_order_id = None
        self.last_heading = None
        self.last_message = ""
        self.handover_active = False
        self.handover_status = "none"
        self.handover_reason = ""
        self.handover_started_at = ""
        self._write_handover_file()

    def _write_handover_file(self) -> None:
        try:
            self.vault._ensure_dir()
            data = {
                "active": self.handover_active,
                "status": self.handover_status,
                "reason": self.handover_reason,
                "origin": self.current_origin,
                "url": self.current_url,
                "started_at": self.handover_started_at,
                "payment_state": self.payment_state,
                "payment_locked": self.payment_locked,
            }
            self.history.handover_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        except Exception:
            pass

    def _save_debug_shot_sync(self, b64_data: str, tag: str) -> Optional[str]:
        settings = self.vault.load_settings()
        if not settings.get("save_debug_screenshots", True):
            return None
        return self.history.save_screenshot_b64(b64_data, tag=tag)

    async def capture_b64(self, timeout: float = 8.0) -> Optional[str]:
        if not self.browser or "browser_screenshot" not in self.browser.tools:
            return None
        try:
            res = await asyncio.wait_for(self.browser.client.call_tool("browser_screenshot", {}), timeout)
            if not res.isError:
                for part in res.content:
                    if part.type == "image" and part.data:
                        return part.data
        except Exception:
            return None
        return None

    async def maybe_save_debug_screenshot(self, tag: str, timeout: float = 5.0) -> Optional[str]:
        settings = self.vault.load_settings()
        if not settings.get("save_debug_screenshots", True):
            return None
        b64 = await self.capture_b64(timeout=timeout)
        if not b64:
            return None
        return self.history.save_screenshot_b64(b64, tag=tag)

    def log_event(
        self,
        tool: str,
        args: dict[str, Any],
        response: Any,
        status: str,
        started: float,
        screenshot: Optional[str] = None,
        note: str = "",
    ) -> None:
        try:
            settings = self.vault.load_settings()
            safe_args = self._scrub_obj(args)
            safe_resp = self._scrub_obj(response)
            if isinstance(safe_resp, str) and len(safe_resp) > 2500:
                safe_resp = safe_resp[:2500] + " ...[truncated]"
            self.history.record(
                tool=tool,
                args=safe_args,
                response=safe_resp,
                status=status,
                duration_ms=int((time.monotonic() - started) * 1000),
                origin=self.current_origin,
                screenshot=screenshot,
                note=note,
                max_events=int(settings.get("max_history_events", 300)),
            )
        except Exception:
            pass

    async def _eval_json(self, expression: str) -> Any:
        key = self.browser.key("browser_evaluate", "expression", "script", "code", "function")
        raw = await self.browser.call("browser_evaluate", **{key: expression})
        data = json.loads(raw)
        if isinstance(data, str):
            data = json.loads(data)
        return data

    async def _safe_call(self, tool_name: str, capture_shot: bool = False, **kwargs: Any) -> tuple[str, str, Optional[str]]:
        blocked = self._blocked_error()
        if blocked:
            return json.dumps(blocked), "blocked", None
        text = await self.browser.call(tool_name, **kwargs)
        shot = await self.maybe_save_debug_screenshot(tool_name.replace("browser_", "")) if capture_shot else None
        return self._scrub(text), "ok", shot

    async def _inspect(self) -> dict:
        data = await self._eval_json(SCAN_JS)
        if isinstance(data, dict) and data.get("origin"):
            self.current_origin = data["origin"]
        return self._scrub_obj(data)

    def _origin_allowed(self, origin: str, settings: dict) -> bool:
        allowed = settings.get("allowed_origins") or []
        if not allowed:
            return True
        norm = origin.rstrip("/").lower()
        return any(norm == a.rstrip("/").lower() for a in allowed)

    # ---------------- Live Bridge for Admin Portal Handover ----------------
    def start_bridge(self, loop: asyncio.AbstractEventLoop) -> None:
        self.loop = loop
        self.bridge_token = secrets.token_urlsafe(24)
        runtime_ref = self

        class BridgeHandler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _reply(self, payload: Any, code: int = 200, mime: str = "application/json"):
                body = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", mime)
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _auth(self) -> bool:
                expected_host = f"127.0.0.1:{self.server.server_port}"
                return (
                    self.headers.get("Host") == expected_host
                    and self.headers.get("Authorization") == f"Bearer {runtime_ref.bridge_token}"
                )

            def _read_json(self) -> dict:
                n = int(self.headers.get("Content-Length", "0"))
                if n <= 0:
                    return {}
                if n > 2_000_000:
                    raise ValueError("Payload too large")
                return json.loads(self.rfile.read(n).decode("utf-8"))

            def do_GET(self):
                if not self._auth():
                    return self._reply({"error": "unauthorized"}, 403)
                try:
                    fut = asyncio.run_coroutine_threadsafe(
                        runtime_ref.bridge_dispatch("GET", self.path, {}), runtime_ref.loop
                    )
                    res = fut.result(timeout=30)
                    return self._reply(res)
                except Exception as exc:
                    return self._reply({"error": str(exc)}, 500)

            def do_POST(self):
                if not self._auth():
                    return self._reply({"error": "unauthorized"}, 403)
                try:
                    body = self._read_json()
                    fut = asyncio.run_coroutine_threadsafe(
                        runtime_ref.bridge_dispatch("POST", self.path, body), runtime_ref.loop
                    )
                    res = fut.result(timeout=35)
                    return self._reply(res)
                except Exception as exc:
                    return self._reply({"error": str(exc)}, 500)

        self.bridge_server = ThreadingHTTPServer(("127.0.0.1", 0), BridgeHandler)
        port = self.bridge_server.server_port
        threading.Thread(target=self.bridge_server.serve_forever, daemon=True).start()
        try:
            self.vault._ensure_dir()
            info = {
                "port": port,
                "token": self.bridge_token,
                "pid": os.getpid(),
                "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            }
            with os.fdopen(
                os.open(str(self.bridge_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8"
            ) as f:
                json.dump(info, f)
        except Exception:
            pass

    def ensure_proxy_running(self) -> str:
        if self.proxy and self.proxy.port:
            return self.proxy.url
        settings = self.vault.load_settings()
        port = int(settings.get("proxy_port", 8888) or 8888)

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
        try:
            ensure_local_ca(self.vault.dir)
        except Exception:
            pass
        return self.proxy.start()

    def sync_proxy_to_settings(self) -> Optional[str]:
        flow = self.vault.load_settings().get("checkout_flow", "obscura_inject")
        if flow in ("token_proxy", "both"):
            try:
                return self.ensure_proxy_running()
            except Exception:
                return None
        if self.proxy:
            self.stop_proxy()
        return None

    def stop_proxy(self) -> None:
        self.proxied_browser.close()
        if self.proxy:
            self.proxy.stop()
            self.proxy = None

    def stop_bridge(self) -> None:
        self.stop_proxy()
        if self.bridge_server:
            try:
                self.bridge_server.shutdown()
                self.bridge_server.server_close()
            except Exception:
                pass
            self.bridge_server = None
        try:
            if self.bridge_path.exists():
                self.bridge_path.unlink()
        except Exception:
            pass

    async def bridge_dispatch(self, method: str, path: str, body: dict) -> dict:
        async with self.lock:
            if method == "GET" and path == "/state":
                return {
                    "connected": self.browser is not None,
                    "origin": self.current_origin,
                    "url": self.current_url,
                    "handover_active": self.handover_active,
                    "handover_status": self.handover_status,
                    "handover_reason": self.handover_reason,
                    "handover_started_at": self.handover_started_at,
                    "payment_state": self.payment_state,
                    "payment_locked": self.payment_locked,
                }
            if method == "GET" and path == "/screenshot":
                b64 = await self.capture_b64()
                if not b64:
                    return {"error": "No screenshot available from Obscura."}
                return {"png_b64": b64}
            if method == "GET" and path == "/controls":
                data = await self._eval_json(_LIST_CONTROLS_JS)
                if isinstance(data, dict) and data.get("origin"):
                    self.current_origin = data["origin"]
                    self.current_url = data.get("url", self.current_url)
                return data
            if method == "POST" and path == "/fill":
                sel = str(body.get("selector") or "")
                val = str(body.get("value") or "")
                if not sel:
                    return {"error": "Missing selector."}
                try:
                    await self.browser.call("browser_fill", selector=sel, value=val)
                except Exception:
                    pass
                # Also apply native prototype value setter + input/change/keyup so React/Next.js state syncs!
                try:
                    payload_json = json.dumps({"selector": sel, "value": val})
                    await self._eval_json(f"({_FILL_REACT_JS})({payload_json})")
                except Exception:
                    pass
                self.log_event("handover_fill", {"selector": sel, "value": "[PRIVATE]"}, {"ok": True}, "handover", time.monotonic())
                return {"ok": True}
            if method == "POST" and path == "/click":
                sel = str(body.get("selector") or "")
                if not sel:
                    return {"error": "Missing selector."}
                try:
                    await self.browser.call("browser_click", selector=sel)
                except Exception:
                    await self._eval_json(f"({_CLICK_SEL_JS})({json.dumps(sel)})")
                await asyncio.sleep(0.8)
                shot = await self.maybe_save_debug_screenshot("handover_click")
                self.log_event("handover_click", {"selector": sel}, {"ok": True}, "handover", time.monotonic(), screenshot=shot)
                return {"ok": True, "screenshot": shot}
            if method == "POST" and path == "/click_at":
                nx = float(body.get("nx", 0.5))
                ny = float(body.get("ny", 0.5))
                res = await self._eval_json(f"({_CLICK_AT_JS})({json.dumps({'nx': nx, 'ny': ny})})")
                await asyncio.sleep(0.6)
                shot = await self.maybe_save_debug_screenshot("handover_tap")
                self.log_event("handover_click_at", {"nx": round(nx, 3), "ny": round(ny, 3), "tag": res.get("tag")}, {"ok": res.get("ok")}, "handover", time.monotonic(), screenshot=shot)
                return res
            if method == "POST" and path == "/scroll":
                direction = str(body.get("direction") or "down")
                await self.browser.call("browser_scroll", direction=direction)
                await asyncio.sleep(0.3)
                return {"ok": True}
            if method == "POST" and path == "/press":
                key = str(body.get("key") or "Enter")
                sel = body.get("selector") or None
                args = {"key": key, **({"selector": sel} if sel else {})}
                await self.browser.call("browser_press_key", **args)
                await asyncio.sleep(0.6)
                return {"ok": True}
            if method == "POST" and path == "/navigate":
                url = str(body.get("url") or "").strip()
                origin, clean_url = _validate_url(url, allow_localhost=True)
                await self.browser.call("browser_navigate", url=clean_url)
                self.current_origin = origin
                self.current_url = clean_url
                return {"ok": True, "origin": origin, "url": clean_url}
            if method == "POST" and path == "/reload":
                await self.browser.call("browser_reload")
                await asyncio.sleep(0.5)
                return {"ok": True}
            if method == "POST" and path == "/back":
                await self.browser.call("browser_back")
                await asyncio.sleep(0.5)
                return {"ok": True}
            if method == "POST" and path == "/import_storage":
                raw_state = body.get("state")
                if isinstance(raw_state, str):
                    raw_state = json.loads(raw_state)
                if not isinstance(raw_state, dict):
                    return {"error": "Provide a JSON object with {cookies: [...], origins: [...]}."}
                await self.browser.call("browser_set_storage_state", state=raw_state)
                self.log_event("handover_import_storage", {"keys": list(raw_state.keys())}, {"ok": True}, "handover", time.monotonic())
                return {"ok": True}
            if method == "POST" and path == "/resume":
                self.handover_active = False
                self.handover_status = "resumed"
                self.payment_locked = False
                self._write_handover_file()
                shot = await self.maybe_save_debug_screenshot("handover_done")
                self.log_event("handover_resume", {}, {"status": "resumed"}, "handover", time.monotonic(), screenshot=shot)
                return {"ok": True, "handover_status": "resumed"}
            if method == "POST" and path == "/cancel":
                try:
                    await self.browser.close_page()
                except Exception:
                    pass
                self.handover_active = False
                self.handover_status = "cancelled"
                self.payment_locked = False
                self._write_handover_file()
                self.log_event("handover_cancel", {}, {"status": "cancelled"}, "handover", time.monotonic())
                return {"ok": True, "handover_status": "cancelled"}
            if method == "POST" and path == "/start_manual":
                self.handover_active = True
                self.handover_status = "waiting"
                self.handover_reason = str(body.get("reason") or "Manual user takeover from Admin Portal")
                self.handover_started_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                self._write_handover_file()
                return {"ok": True, "handover_active": True}
            return {"error": "Not found"}

    # ---------------- Core Payment Execution ----------------
    async def pay(self, submit: Optional[bool] = None) -> tuple[dict, str, Optional[str]]:
        settings = self.vault.load_settings()
        flow = settings.get("checkout_flow", "obscura_inject")
        if flow == "token_proxy":
            return (
                {
                    "error": "flow_disabled",
                    "message": (
                        "Relay is configured for 'token_proxy' mode. Use your own browser routed "
                        "through the Relay proxy and call issue_one_time_card(merchant_origin=...) instead."
                    ),
                },
                "blocked",
                None,
            )
        if not self.vault.has_card():
            return (
                {
                    "error": "no_card_configured",
                    "message": (
                        "No default card is saved in the local Relay vault. "
                        "Open the Relay Admin Portal on this PC to add a card locally. "
                        "Never paste card details into chat."
                    ),
                },
                "error",
                None,
            )

        if self.handover_active:
            return self._blocked_error(), "blocked", None

        try:
            card = self.vault.get_default_card()
        except Exception as exc:
            return {"error": "vault_unlock_failed", "message": str(exc)}, "error", None
        if card is None:
            return {"error": "no_card_configured", "message": "Vault is empty."}, "error", None

        if self.payment_state in ("submitted", "paid", "challenge_required", "uncertain"):
            return (
                {
                    "error": "already_attempted",
                    "message": "A payment was already attempted on this page. Call payment_reset() before starting another.",
                    "state": self.payment_state,
                },
                "error",
                None,
            )

        try:
            info = await self._inspect()
        except Exception as exc:
            return (
                {
                    "error": "inspect_failed",
                    "message": f"Could not inspect the checkout page ({type(exc).__name__}: {exc}). Make sure the page finished loading.",
                },
                "error",
                None,
            )

        origin = info.get("origin", "")
        try:
            _validate_url(origin + "/", allow_localhost=bool(settings.get("allow_localhost", True)))
        except ValueError as exc:
            return {"error": "unsupported_origin", "message": str(exc), "origin": origin}, "error", None

        if not self._origin_allowed(origin, settings):
            return (
                {
                    "error": "origin_not_allowed",
                    "message": f"Merchant {origin} is not in your configured allowed_origins list.",
                    "origin": origin,
                },
                "error",
                None,
            )

        issues = list(info.get("issues") or [])
        selectors = info.get("selectors") or {}
        field_meta = info.get("field_meta") or {}
        expiry_mode = info.get("expiry_mode", "missing")
        amount = info.get("amount")
        currency = info.get("currency")

        if "iframe_payment_fields" in issues:
            shot = await self.maybe_save_debug_screenshot("pay_iframe")
            return (
                {
                    "error": "iframe_checkout_not_supported",
                    "message": (
                        "This merchant renders card fields inside a cross-origin hosted payment iframe. "
                        "Obscura top-frame automation cannot directly fill inside cross-origin PCI iframes yet."
                    ),
                    "origin": origin,
                    "payment_iframes": info.get("payment_iframes", []),
                    "amount": amount,
                    "currency": currency,
                },
                "error",
                shot,
            )

        blocking_issues = [
            i for i in issues
            if i not in ("missing_submit_button", "multiple_submit_buttons")
        ]
        if blocking_issues:
            shot = await self.maybe_save_debug_screenshot("pay_notready")
            return (
                {
                    "error": "checkout_not_ready",
                    "message": "Could not unambiguously locate all required card fields on the page.",
                    "issues": blocking_issues,
                    "detected_fields": info.get("fields", []),
                    "origin": origin,
                    "amount": amount,
                    "currency": currency,
                },
                "error",
                shot,
            )

        max_amount = float(settings.get("max_amount", 0.0) or 0.0)
        if max_amount > 0 and amount is not None and amount > max_amount:
            return (
                {
                    "error": "amount_exceeds_limit",
                    "message": f"Detected total {currency or ''} {amount} exceeds your configured max_amount ({max_amount}).",
                    "origin": origin,
                    "amount": amount,
                    "currency": currency,
                },
                "error",
                None,
            )

        do_submit = (not bool(settings.get("dry_run", False))) and (
            bool(settings.get("auto_submit", True)) if submit is None else bool(submit)
        )
        if do_submit and not selectors.get("submit"):
            return (
                {
                    "error": "missing_submit_button",
                    "message": "Card fields were detected, but no unique submit/Pay button was found. Try dry-run or inspect checkout.",
                    "issues": issues,
                    "origin": origin,
                },
                "error",
                None,
            )

        # Engage hard lock BEFORE injecting any secret into the page.
        self.active_card_ref = card
        self.payment_locked = True
        self.last_origin = origin
        self.last_amount = amount
        self.last_currency = currency
        self.last_card_summary = card.public_summary()

        values: dict[str, str] = {
            "number": card.pan,
            "security": card.cvv,
        }
        if expiry_mode == "combined":
            fmt = (field_meta.get("expiry") or {}).get("format", "MM/YY")
            if fmt == "MM/YYYY":
                values["expiry"] = card.expiry_mm_yyyy
            elif fmt == "MMYY":
                values["expiry"] = card.expiry_month + card.expiry_year[-2:]
            else:
                values["expiry"] = card.expiry_mm_yy
        elif expiry_mode == "split":
            values["month"] = card.expiry_month
            values["year"] = card.expiry_year

        if selectors.get("holder") and card.cardholder:
            values["holder"] = card.cardholder

        fill_selectors = {k: v for k, v in selectors.items() if k in values}
        payload_json = json.dumps({"selectors": fill_selectors, "values": values})

        try:
            fill_expr = f"({_MASK_AND_FILL_JS})({payload_json})"
            fill_result = await self._eval_json(fill_expr)
        except Exception:
            self.payment_state = "error"
            return (
                {
                    "state": "error",
                    "error": "autofill_failed",
                    "message": "Failed to inject card values into checkout fields. Page remains locked; call payment_reset().",
                    "origin": origin,
                    "brand": card.brand,
                    "last4": card.last4,
                },
                "error",
                None,
            )
        finally:
            values.clear()
            del payload_json

        missing_filled = [k for k in ("number", "security") if not fill_result.get(k)]
        if expiry_mode == "combined" and not fill_result.get("expiry"):
            missing_filled.append("expiry")
        if expiry_mode == "split" and (not fill_result.get("month") or not fill_result.get("year")):
            missing_filled.append("expiry")

        if missing_filled:
            self.payment_state = "error"
            return (
                {
                    "state": "error",
                    "error": "partial_fill",
                    "message": f"Failed to fill fields: {', '.join(missing_filled)}. Page remains locked; call payment_reset().",
                    "origin": origin,
                    "brand": card.brand,
                    "last4": card.last4,
                },
                "error",
                None,
            )

        # Save a masked debug screenshot locally ONLY (never sent to agent).
        masked_shot = await self.maybe_save_debug_screenshot("pay_masked", timeout=4.0)

        if not do_submit:
            self.payment_state = "filled_dry_run"
            self.last_message = "Card fields filled and masked (dry run; submit button not clicked)."
            self._write_handover_file()
            return (
                {
                    "state": self.payment_state,
                    "merchant_submitted": False,
                    "origin": origin,
                    "item": self._scrub(info.get("item", "")),
                    "amount": amount,
                    "currency": currency,
                    "brand": card.brand,
                    "last4": card.last4,
                    "filled_fields": sorted(k for k, ok in fill_result.items() if ok),
                    "message": self.last_message,
                },
                "dry_run",
                masked_shot,
            )

        return await self._submit_and_confirm(info, selectors, card, masked_shot)

    async def refresh_post_submit_state(self, pre_url: str = "") -> Optional[dict]:
        """Safely inspect the live page after submit to promote submitted -> paid/declined/challenge_required.

        Keeps payment_locked=True and NEVER exposes raw page HTML or card values to the agent.
        """
        if not self.browser:
            return None
        try:
            post = await self._inspect()
        except Exception as exc:
            self.last_message = f"Payment submitted. Could not read post-submit status safely ({type(exc).__name__})."
            return None

        signals = post.get("signals") or {}
        receipt = post.get("receipt") or {}
        order_id = self._scrub(receipt.get("order_id") or "") if receipt.get("order_id") else None
        heading = self._scrub(receipt.get("heading") or "") if receipt.get("heading") else None
        if order_id:
            self.last_order_id = order_id
        if heading:
            self.last_heading = heading

        if signals.get("challenge"):
            self.payment_state = "challenge_required"
            self.last_message = (
                "Merchant requested 3DS / OTP verification. Call request_handover() "
                "so the user can complete verification in the Relay Admin Portal."
            )
        elif signals.get("decline"):
            self.payment_state = "declined"
            self.last_message = heading or "Merchant reported the payment was declined or failed."
        elif signals.get("success"):
            self.payment_state = "paid"
            if order_id:
                self.last_message = f"Order confirmed ({heading or 'Order placed'}) — Order #{order_id}."
            else:
                self.last_message = heading or "Merchant displayed a payment/order confirmation message."
        elif pre_url and post.get("url") != pre_url:
            self.payment_state = "submitted"
            self.last_message = "Payment submitted and page navigated. Call payment_status() to re-check or verify with the merchant."
        else:
            self.payment_state = "submitted"
            self.last_message = "Payment button clicked. Verify final order status on the merchant."
        self._write_handover_file()
        return post

    async def _submit_and_confirm(self, info: dict, selectors: dict, card: CardRecord, masked_shot: Optional[str]) -> tuple[dict, str, Optional[str]]:
        origin = info.get("origin", "")
        amount = info.get("amount")
        currency = info.get("currency")
        self.payment_state = "uncertain"
        submit_sel = selectors["submit"]
        try:
            await self.browser.call("browser_click", selector=submit_sel)
        except Exception:
            self.last_message = "Submit click failed or timed out. Verify with the merchant before retrying."
            self._write_handover_file()
            return (
                {
                    "state": "uncertain",
                    "merchant_submitted": True,
                    "origin": origin,
                    "amount": amount,
                    "currency": currency,
                    "brand": card.brand,
                    "last4": card.last4,
                    "message": self.last_message,
                },
                "uncertain",
                masked_shot,
            )

        # Adaptive check: inspect IMMEDIATELY (0ms delay for fast confirmations), then back off
        # up to the user-configured confirm_wait_seconds (default 12s). For slower gateways (up to minutes),
        # payment_pay returns cleanly and payment_status() re-checks the live page on each poll.
        settings = self.vault.load_settings()
        max_wait = max(0.5, min(float(settings.get("confirm_wait_seconds", 12.0)), 120.0))
        deadline = time.monotonic() + max_wait
        backoff = 0.1
        pre_url = info.get("url", "")
        post = None
        while True:
            post = await self.refresh_post_submit_state(pre_url=pre_url)
            if self.payment_state in ("paid", "declined", "challenge_required"):
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            await asyncio.sleep(min(backoff, remaining))
            backoff = min(backoff * 2, 1.5)

        post_shot = await self.maybe_save_debug_screenshot("pay_result", timeout=4.0)
        post_title = self._scrub((post or {}).get("title", ""))
        return (
            {
                "state": self.payment_state,
                "merchant_submitted": True,
                "origin": origin,
                "item": self._scrub(info.get("item", "")),
                "amount": amount,
                "currency": currency,
                "brand": card.brand,
                "last4": card.last4,
                "order_id": self.last_order_id,
                "confirmation_heading": self.last_heading,
                "post_title": post_title,
                "message": self.last_message,
            },
            self.payment_state,
            post_shot or masked_shot,
        )


runtime = RelayRuntime()


@asynccontextmanager
async def lifespan(_app: FastMCP):
    allow_private = os.getenv("RELAY_ALLOW_LOCALHOST", "1") != "0"
    loop = asyncio.get_running_loop()
    async with connect(sandbox=allow_private) as browser:
        runtime.browser = browser
        browser.lock = runtime.lock
        runtime.start_bridge(loop)
        if runtime.vault.load_settings().get("checkout_flow") in ("token_proxy", "both"):
            try:
                runtime.ensure_proxy_running()
            except Exception:
                pass
        runtime._write_handover_file()
        try:
            yield {}
        finally:
            runtime.stop_bridge()
            runtime._reset_state()


app = FastMCP(
    "Relay",
    lifespan=lifespan,
    instructions=_startup_instructions(),
)


@app.tool(annotations=READONLY)
async def engine_status() -> dict:
    """Check Relay, Obscura browser status, active checkout_flow guidance, proxy URL, and vault summary.

    ALWAYS call this first so you know whether to use Flow A (Obscura + payment_pay)
    or Flow B (external local browser via proxy + issue_one_time_card).
    """
    t0 = time.monotonic()
    b = runtime.browser
    flow = runtime.vault.load_settings().get("checkout_flow", "obscura_inject")
    proxy_url = runtime.sync_proxy_to_settings()
    res = {
        "mode": "live_merchant",
        "engine": b.info.name if b else "unavailable",
        "version": b.info.version if b else "",
        "obscura_tools": len(b.tools) if b else 0,
        "payment_state": runtime.payment_state,
        "payment_locked": runtime.payment_locked,
        "handover_active": runtime.handover_active,
        "handover_status": runtime.handover_status,
        "checkout_flow": flow,
        "flow_guidance": _flow_guidance(flow, proxy_url),
        "proxy_running": proxy_url is not None,
        "proxy_url": proxy_url,
        "vault": runtime.vault.public_status(),
    }
    runtime.log_event("engine_status", {}, res, "ok", t0)
    return res


@app.tool()
async def browser_navigate(
    url: str,
    wait_until: Literal["load", "domcontentloaded", "networkidle0"] = "load",
) -> dict:
    """Navigate to any HTTPS merchant URL (or localhost for testing). Clears any prior locked checkout page first."""
    t0 = time.monotonic()
    async with runtime.lock:
        if runtime.handover_active:
            err = runtime._blocked_error()
            runtime.log_event("browser_navigate", {"url": url}, err, "blocked", t0)
            return err
        settings = runtime.vault.load_settings()
        try:
            origin, clean_url = _validate_url(url, allow_localhost=bool(settings.get("allow_localhost", True)))
        except ValueError as exc:
            err = {"error": str(exc)}
            runtime.log_event("browser_navigate", {"url": url}, err, "error", t0)
            return err
        if not runtime._origin_allowed(origin, settings):
            err = {"error": f"Origin {origin} is not in allowed_origins."}
            runtime.log_event("browser_navigate", {"url": url}, err, "error", t0)
            return err
        if runtime.payment_locked:
            try:
                await runtime.browser.close_page()
            except Exception:
                pass
            runtime._reset_state()
        out = await runtime.browser.call("browser_navigate", url=clean_url, waitUntil=wait_until)
        runtime.current_origin = origin
        runtime.current_url = clean_url
        runtime._write_handover_file()
        shot = await runtime.maybe_save_debug_screenshot("navigate")
        flow = settings.get("checkout_flow", "obscura_inject")
        res = {"origin": origin, "url": clean_url, "checkout_flow": flow, "status": runtime._scrub(out)[:500]}
        if flow == "token_proxy":
            proxy_url = runtime.sync_proxy_to_settings()
            res["warning"] = (
                f"checkout_flow is 'token_proxy': payment_pay() is disabled on this built-in Obscura browser. "
                f"To pay, either use an external local browser routed through {proxy_url or 'http://127.0.0.1:8888'} "
                f"with issue_one_time_card(), or switch Relay Portal → Guardrails to 'Obscura Inject' / 'Both Flows'."
            )
        runtime.log_event("browser_navigate", {"url": clean_url, "wait_until": wait_until}, res, "ok", t0, screenshot=shot)
        return res


@app.tool(annotations=READONLY)
async def browser_snapshot(max_chars: int = 4000) -> str:
    """Return a concise text snapshot of the current page with element refs (blocked while locked or in handover)."""
    t0 = time.monotonic()
    async with runtime.lock:
        text, status, shot = await runtime._safe_call(
            "browser_snapshot", capture_shot=False, max_chars=max(200, min(int(max_chars), 12000))
        )
        runtime.log_event("browser_snapshot", {"max_chars": max_chars}, text, status, t0, screenshot=shot)
        return text


@app.tool(annotations=READONLY)
async def browser_markdown(max_chars: int = 4000) -> str:
    """Return the rendered page content as clean Markdown (blocked while locked or in handover)."""
    t0 = time.monotonic()
    async with runtime.lock:
        text, status, _ = await runtime._safe_call(
            "browser_markdown", max_chars=max(200, min(int(max_chars), 12000))
        )
        runtime.log_event("browser_markdown", {"max_chars": max_chars}, text, status, t0)
        return text


@app.tool(annotations=READONLY)
async def browser_screenshot() -> list[TextContent | ImageContent]:
    """Capture a PNG screenshot of the page BEFORE payment fill / handover. Hard-blocked once locked."""
    t0 = time.monotonic()
    async with runtime.lock:
        blocked = runtime._blocked_error()
        if blocked:
            runtime.log_event("browser_screenshot", {}, blocked, "blocked", t0)
            return [TextContent(type="text", text=json.dumps(blocked))]
        if "browser_screenshot" not in runtime.browser.tools:
            msg = "browser_screenshot is not supported by this Obscura build."
            runtime.log_event("browser_screenshot", {}, {"error": msg}, "error", t0)
            return [TextContent(type="text", text=msg)]
        result = await asyncio.wait_for(runtime.browser.client.call_tool("browser_screenshot", {}), 30)
        if result.isError:
            runtime.log_event("browser_screenshot", {}, {"error": "failed"}, "error", t0)
            return [TextContent(type="text", text="Screenshot failed.")]
        for part in result.content:
            if part.type == "image":
                saved = runtime._save_debug_shot_sync(part.data, tag="agent_shot")
                runtime.log_event("browser_screenshot", {}, {"mimeType": part.mimeType, "saved": saved}, "ok", t0, screenshot=saved)
                return [ImageContent(type="image", data=part.data, mimeType=part.mimeType)]
        runtime.log_event("browser_screenshot", {}, {"error": "empty"}, "error", t0)
        return [TextContent(type="text", text="No image returned by Obscura.")]


@app.tool()
async def browser_click(ref: Optional[str] = None, selector: Optional[str] = None) -> str:
    """Click an element by snapshot ref (e.g. 'e3') or CSS selector (blocked while locked or in handover)."""
    t0 = time.monotonic()
    async with runtime.lock:
        args = {k: v for k, v in (("ref", ref), ("selector", selector)) if v}
        if not args:
            err = json.dumps({"error": "Provide ref or selector."})
            runtime.log_event("browser_click", args, err, "error", t0)
            return err
        text, status, shot = await runtime._safe_call("browser_click", capture_shot=True, **args)
        runtime.log_event("browser_click", args, text, status, t0, screenshot=shot)
        return text


@app.tool()
async def browser_fill(value: str, ref: Optional[str] = None, selector: Optional[str] = None) -> str:
    """Fill a non-payment input (address, email, search, coupon). Payment fields must use payment_pay()."""
    t0 = time.monotonic()
    async with runtime.lock:
        blocked = runtime._blocked_error()
        if blocked:
            runtime.log_event("browser_fill", {"ref": ref, "selector": selector}, blocked, "blocked", t0)
            return json.dumps(blocked)
        if looks_like_card_number(value):
            err = {
                "error": "card_number_blocked",
                "message": "Do not enter card numbers directly. Call payment_pay() to use the encrypted local vault.",
            }
            runtime.log_event("browser_fill", {"ref": ref, "selector": selector}, err, "blocked", t0)
            return json.dumps(err)
        if selector:
            try:
                res = await runtime._eval_json(
                    f"JSON.stringify({{kind: ({_CHECK_PAYMENT_FIELD_JS})({json.dumps(selector)})}})"
                )
                kind = res.get("kind", "") if isinstance(res, dict) else ""
                if kind in ("cc-number", "cc-csc", "cc-exp", "cc-exp-month", "cc-exp-year"):
                    err = {
                        "error": "payment_field_protected",
                        "message": f"Target field looks like {kind}. Call payment_pay() instead so Relay fills it securely.",
                    }
                    runtime.log_event("browser_fill", {"selector": selector}, err, "blocked", t0)
                    return json.dumps(err)
            except Exception:
                pass
        args: dict[str, Any] = {"value": value}
        if ref:
            args["ref"] = ref
        if selector:
            args["selector"] = selector
        if not ref and not selector:
            return json.dumps({"error": "Provide ref or selector."})
        text, status, _ = await runtime._safe_call("browser_fill", **args)
        runtime.log_event("browser_fill", {"ref": ref, "selector": selector, "value_len": len(value)}, text, status, t0)
        return text


@app.tool()
async def browser_type(text: str, ref: Optional[str] = None, selector: Optional[str] = None) -> str:
    """Type into a non-payment input. Card numbers and payment fields are protected."""
    t0 = time.monotonic()
    async with runtime.lock:
        blocked = runtime._blocked_error()
        if blocked:
            runtime.log_event("browser_type", {"ref": ref, "selector": selector}, blocked, "blocked", t0)
            return json.dumps(blocked)
        if looks_like_card_number(text):
            err = {
                "error": "card_number_blocked",
                "message": "Do not type card numbers directly. Call payment_pay() to use the encrypted local vault.",
            }
            runtime.log_event("browser_type", {"ref": ref, "selector": selector}, err, "blocked", t0)
            return json.dumps(err)
        if selector:
            try:
                res = await runtime._eval_json(
                    f"JSON.stringify({{kind: ({_CHECK_PAYMENT_FIELD_JS})({json.dumps(selector)})}})"
                )
                kind = res.get("kind", "") if isinstance(res, dict) else ""
                if kind in ("cc-number", "cc-csc", "cc-exp", "cc-exp-month", "cc-exp-year"):
                    err = {
                        "error": "payment_field_protected",
                        "message": f"Target field looks like {kind}. Call payment_pay() instead.",
                    }
                    runtime.log_event("browser_type", {"selector": selector}, err, "blocked", t0)
                    return json.dumps(err)
            except Exception:
                pass
        args: dict[str, Any] = {"text": text}
        if ref:
            args["ref"] = ref
        if selector:
            args["selector"] = selector
        if not ref and not selector:
            return json.dumps({"error": "Provide ref or selector."})
        out, status, _ = await runtime._safe_call("browser_type", **args)
        runtime.log_event("browser_type", {"ref": ref, "selector": selector, "text_len": len(text)}, out, status, t0)
        return out


@app.tool()
async def browser_select_option(selector: str, value: str) -> str:
    """Select an option on a <select> dropdown (blocked while locked or in handover)."""
    t0 = time.monotonic()
    async with runtime.lock:
        text, status, _ = await runtime._safe_call("browser_select_option", selector=selector, value=value)
        runtime.log_event("browser_select_option", {"selector": selector, "value": value}, text, status, t0)
        return text


@app.tool()
async def browser_press_key(key: str, selector: Optional[str] = None) -> str:
    """Press a keyboard key such as Enter, Tab, or Escape (blocked while locked or in handover)."""
    t0 = time.monotonic()
    async with runtime.lock:
        args = {"key": key, **({"selector": selector} if selector else {})}
        text, status, _ = await runtime._safe_call("browser_press_key", **args)
        runtime.log_event("browser_press_key", args, text, status, t0)
        return text


@app.tool()
async def browser_scroll(
    direction: Literal["top", "bottom", "up", "down", "left", "right"] = "down",
    amount: Optional[int] = None,
    ref: Optional[str] = None,
    selector: Optional[str] = None,
) -> str:
    """Scroll the page (blocked while locked or in handover)."""
    t0 = time.monotonic()
    async with runtime.lock:
        args: dict[str, Any] = {"direction": direction}
        if amount is not None:
            args["amount"] = amount
        if ref:
            args["ref"] = ref
        if selector:
            args["selector"] = selector
        text, status, _ = await runtime._safe_call("browser_scroll", **args)
        runtime.log_event("browser_scroll", args, text, status, t0)
        return text


@app.tool()
async def browser_wait_for(
    selector: Optional[str] = None,
    text: Optional[str] = None,
    timeout: int = 15,
) -> str:
    """Wait for a CSS selector or text to appear (blocked while locked or in handover)."""
    t0 = time.monotonic()
    async with runtime.lock:
        t = max(1, min(int(timeout), 30))
        if selector:
            out, status, _ = await runtime._safe_call("browser_wait_for", selector=selector, timeout=t)
            runtime.log_event("browser_wait_for", {"selector": selector, "timeout": t}, out, status, t0)
            return out
        if text:
            out, status, _ = await runtime._safe_call("browser_wait_for_text", text=text, timeout=t)
            runtime.log_event("browser_wait_for", {"text": text, "timeout": t}, out, status, t0)
            return out
        return json.dumps({"error": "Provide selector or text."})


@app.tool()
async def browser_back() -> str:
    """Navigate back (blocked while locked or in handover)."""
    t0 = time.monotonic()
    async with runtime.lock:
        text, status, shot = await runtime._safe_call("browser_back", capture_shot=True)
        runtime.log_event("browser_back", {}, text, status, t0, screenshot=shot)
        return text


@app.tool()
async def browser_reload() -> str:
    """Reload the current page (blocked while locked or in handover)."""
    t0 = time.monotonic()
    async with runtime.lock:
        text, status, shot = await runtime._safe_call("browser_reload", capture_shot=True)
        runtime.log_event("browser_reload", {}, text, status, t0, screenshot=shot)
        return text


@app.tool()
async def browser_close() -> dict:
    """Close the current browser page and clear any payment lock or handover."""
    t0 = time.monotonic()
    async with runtime.lock:
        await runtime.browser.close_page()
        runtime._reset_state()
        res = {"state": "idle", "payment_locked": False, "handover_active": False}
        runtime.log_event("browser_close", {}, res, "ok", t0)
        return res


@app.tool(annotations=READONLY)
async def checkout_inspect() -> dict:
    """Detect card checkout fields, currency/total, submit button, and hosted payment iframes without reading input values."""
    t0 = time.monotonic()
    async with runtime.lock:
        blocked = runtime._blocked_error()
        if blocked:
            runtime.log_event("checkout_inspect", {}, blocked, "blocked", t0)
            return blocked
        data = await runtime._inspect()
        shot = await runtime.maybe_save_debug_screenshot("inspect")
        runtime.log_event("checkout_inspect", {}, data, "ok", t0, screenshot=shot)
        return data


@app.tool()
async def request_handover(reason: str, url: Optional[str] = None) -> dict:
    """Pause the agent ONLY when truly necessary: passwords, SSO/passkeys, bank 3DS, or CAPTCHA.

    For normal flows like mobile number, email, address, clicking Continue, or user-provided OTP,
    handle them directly with browser_fill/browser_click instead of calling request_handover().
    """
    t0 = time.monotonic()
    async with runtime.lock:
        if url:
            settings = runtime.vault.load_settings()
            try:
                origin, clean_url = _validate_url(url, allow_localhost=bool(settings.get("allow_localhost", True)))
                await runtime.browser.call("browser_navigate", url=clean_url)
                runtime.current_origin = origin
                runtime.current_url = clean_url
            except Exception as exc:
                err = {"error": f"Could not open handover URL: {exc}"}
                runtime.log_event("request_handover", {"reason": reason, "url": url}, err, "error", t0)
                return err

        runtime.handover_active = True
        runtime.handover_status = "waiting"
        runtime.handover_reason = (reason or "Merchant requires login or verification").strip()[:240]
        runtime.handover_started_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        runtime._write_handover_file()
        shot = await runtime.maybe_save_debug_screenshot("handover_start")
        res = {
            "handover_active": True,
            "status": "waiting",
            "reason": runtime.handover_reason,
            "origin": runtime.current_origin,
            "message": (
                "Agent paused for private user handover. Ask the user to open the Relay Admin Portal "
                "→ Handover tab, complete login/OTP/verification, and click 'Resume Agent'. "
                "Then call handover_status() to continue."
            ),
        }
        runtime.log_event("request_handover", {"reason": reason, "url": url or ""}, res, "handover", t0, screenshot=shot)
        return res


@app.tool(annotations=READONLY)
async def handover_status() -> dict:
    """Check whether the user has finished login/verification in the Admin Portal Handover tab."""
    t0 = time.monotonic()
    async with runtime.lock:
        res = {
            "handover_active": runtime.handover_active,
            "status": runtime.handover_status,
            "reason": runtime.handover_reason,
            "origin": runtime.current_origin,
            "url": runtime.current_url,
            "message": (
                "Still waiting for user in Relay Admin Portal → Handover tab."
                if runtime.handover_active
                else (
                    "Handover complete. You can resume browsing/checkout now."
                    if runtime.handover_status == "resumed"
                    else "No handover active."
                )
            ),
        }
        runtime.log_event("handover_status", {}, res, "ok", t0)
        return res


@app.tool()
async def payment_pay(submit: Optional[bool] = None) -> dict:
    """Securely fill the checkout form with the default card from the local vault and submit if auto_submit is enabled."""
    t0 = time.monotonic()
    async with runtime.lock:
        res, status, shot = await runtime.pay(submit=submit)
        runtime.log_event("payment_pay", {"submit": submit}, res, status, t0, screenshot=shot)
        return res


@app.tool(annotations=READONLY)
async def payment_status() -> dict:
    """Read the sanitized payment status, re-checking the live page when state is submitted/uncertain."""
    t0 = time.monotonic()
    async with runtime.lock:
        if runtime.payment_state in ("submitted", "uncertain", "challenge_required") and not runtime.handover_active:
            await runtime.refresh_post_submit_state()
        res = {
            "state": runtime.payment_state,
            "payment_locked": runtime.payment_locked,
            "handover_active": runtime.handover_active,
            "origin": runtime.last_origin,
            "amount": runtime.last_amount,
            "currency": runtime.last_currency,
            "card": runtime.last_card_summary,
            "order_id": runtime.last_order_id,
            "confirmation_heading": runtime.last_heading,
            "message": runtime.last_message,
        }
        runtime.log_event("payment_status", {}, res, "ok", t0)
        return res


@app.tool()
async def payment_reset() -> dict:
    """Close the locked checkout page and reset payment & handover state to idle."""
    t0 = time.monotonic()
    async with runtime.lock:
        try:
            await runtime.browser.close_page()
        except Exception:
            pass
        runtime._reset_state()
        res = {"state": "idle", "payment_locked": False, "handover_active": False}
        runtime.log_event("payment_reset", {}, res, "ok", t0)
        return res


@app.tool()
async def issue_one_time_card(
    merchant_origin: str,
    ttl_seconds: int = 300,
    max_amount: Optional[float] = None,
) -> dict:
    """Flow B: Issue a single-use synthetic token card bound to one merchant origin.

    Use this when the agent operates its OWN browser (Chrome / Playwright / Puppeteer)
    routed through Relay's local HTTP/HTTPS detokenization proxy (`proxy_url`). When the
    checkout POST hits `merchant_origin`, the proxy swaps the token card with the real
    default card from the local vault in-flight, burns the token, and scrubs responses.
    """
    t0 = time.monotonic()
    async with runtime.lock:
        settings = runtime.vault.load_settings()
        flow = settings.get("checkout_flow", "obscura_inject")
        if flow not in ("token_proxy", "both"):
            err = {
                "error": "token_proxy_disabled",
                "message": (
                    "One-time token card flow is disabled. Switch Checkout Flow to "
                    "'One-Time Token Proxy' or 'Both Flows' in Relay Portal → Guardrails."
                ),
            }
            runtime.log_event("issue_one_time_card", {"merchant_origin": merchant_origin}, err, "blocked", t0)
            return err
        try:
            proxy_url = runtime.ensure_proxy_running()
            minted = runtime.tokens.mint(
                merchant_origin=merchant_origin,
                ttl_seconds=ttl_seconds,
                max_amount=max_amount,
            )
            ca_info = ensure_local_ca(runtime.vault.dir) if merchant_origin.strip().lower().startswith("https://") else None
            res = {
                **minted,
                "proxy_url": proxy_url,
                **(
                    {
                        "https_ca_cert": ca_info["cert_path"],
                        "chrome_spki_flag": f"--ignore-certificate-errors-spki-list={ca_info['spki_sha256_b64']}",
                        "chrome_proxy_flag": f"--proxy-server={proxy_url}",
                    }
                    if ca_info
                    else {}
                ),
                "note": (
                    "Enter ONLY this synthetic token card into your browser routed via proxy_url. "
                    "It is single-use and bound strictly to merchant_origin."
                ),
            }
            # Never log synthetic token PAN/CVV in history either — log metadata only!
            runtime.log_event(
                "issue_one_time_card",
                {"merchant_origin": merchant_origin, "ttl_seconds": ttl_seconds, "max_amount": max_amount},
                {
                    "token_id": minted["token_id"],
                    "bound_origin": minted["bound_origin"],
                    "token_last4": minted["card_number"][-4:],
                    "proxy_url": proxy_url,
                    "expires_at": minted["expires_at"],
                },
                "ok",
                t0,
            )
            return res
        except Exception as exc:
            err = {"error": "mint_failed", "message": str(exc)}
            runtime.log_event("issue_one_time_card", {"merchant_origin": merchant_origin}, err, "error", t0)
            return err


@app.tool(annotations=READONLY)
async def list_one_time_cards() -> dict:
    """List recent one-time token cards (masked metadata only; never real PAN/CVV)."""
    return {
        "proxy_url": runtime.proxy.url if (runtime.proxy and runtime.proxy.port) else None,
        "tokens": runtime.tokens.list_public(),
    }


@app.tool()
async def revoke_one_time_card(token_id: str) -> dict:
    """Immediately revoke an active one-time token card so it can never be detokenized."""
    ok = runtime.tokens.revoke(token_id)
    runtime.log_event("revoke_one_time_card", {"token_id": token_id}, {"revoked": ok}, "ok", time.monotonic())
    return {"token_id": token_id, "revoked": ok}


@app.tool()
async def launch_proxied_browser(url: str) -> dict:
    """Flow B: Auto-launch an isolated local Chrome/Edge/Brave/Chromium window routed through Relay's proxy.

    Creates a temporary browser profile with --proxy-server, --proxy-bypass-list=<-loopback>,
    and scoped --ignore-certificate-errors-spki-list so your normal browser and OS settings
    are never modified. Automatically cleans up on close_proxied_browser() or MCP shutdown.
    """
    t0 = time.monotonic()
    settings = runtime.vault.load_settings()
    if settings.get("checkout_flow", "obscura_inject") not in ("token_proxy", "both"):
        err = {
            "error": "token_proxy_disabled",
            "message": "Switch Checkout Flow Mode to 'One-Time Token Proxy' or 'Both Flows' in Relay Portal → Guardrails.",
        }
        runtime.log_event("launch_proxied_browser", {"url": url}, err, "blocked", t0)
        return err
    try:
        proxy_url = runtime.ensure_proxy_running()
        res = runtime.proxied_browser.launch(url=url, proxy_url=proxy_url)
        runtime.log_event("launch_proxied_browser", {"url": url}, res, "ok", t0)
        return res
    except Exception as exc:
        err = {"error": "launch_failed", "message": str(exc)}
        runtime.log_event("launch_proxied_browser", {"url": url}, err, "error", t0)
        return err


@app.tool()
async def close_proxied_browser() -> dict:
    """Close the ephemeral Flow B proxied browser window and delete its temporary profile."""
    res = runtime.proxied_browser.close()
    runtime.log_event("close_proxied_browser", {}, res, "ok", time.monotonic())
    return res


# ---------------- Built-in Flow B Chrome CDP Automation Tools ----------------
@app.tool()
async def chrome_navigate(url: str) -> dict:
    """Navigate the isolated proxied Chrome window to a URL (no computer control needed)."""
    t0 = time.monotonic()
    try:
        origin, clean_url = _validate_url(url, allow_localhost=bool(runtime.vault.load_settings().get("allow_localhost", True)))
        cdp = runtime.proxied_browser.get_cdp()
        res = await asyncio.to_thread(cdp.navigate, clean_url)
        runtime.proxied_browser.last_url = clean_url
        out = {"origin": origin, **res}
        runtime.log_event("chrome_navigate", {"url": clean_url}, out, "ok", t0)
        return out
    except Exception as exc:
        err = {"error": str(exc)}
        runtime.log_event("chrome_navigate", {"url": url}, err, "error", t0)
        return err


@app.tool(annotations=READONLY)
async def chrome_snapshot(max_chars: int = 3500) -> dict:
    """Read visible text and interactive controls (with CSS selectors) from the isolated proxied Chrome page."""
    t0 = time.monotonic()
    try:
        cdp = runtime.proxied_browser.get_cdp()
        raw = await asyncio.to_thread(cdp.snapshot, max(200, min(int(max_chars), 10000)))
        out = runtime._scrub_obj(raw)
        runtime.log_event("chrome_snapshot", {"max_chars": max_chars}, out, "ok", t0)
        return out
    except Exception as exc:
        err = {"error": str(exc)}
        runtime.log_event("chrome_snapshot", {}, err, "error", t0)
        return err


@app.tool()
async def chrome_click(selector: str) -> dict:
    """Click an element by CSS selector inside the isolated proxied Chrome window."""
    t0 = time.monotonic()
    try:
        cdp = runtime.proxied_browser.get_cdp()
        res = await asyncio.to_thread(cdp.click, selector)
        runtime.log_event("chrome_click", {"selector": selector}, res, "ok" if res.get("ok") else "error", t0)
        return res
    except Exception as exc:
        err = {"error": str(exc)}
        runtime.log_event("chrome_click", {"selector": selector}, err, "error", t0)
        return err


@app.tool()
async def chrome_fill(selector: str, value: str) -> dict:
    """Fill an input or select inside the isolated proxied Chrome window (React/Vue compatible).

    In Flow B, enter ONLY the synthetic token card returned by issue_one_time_card() —
    Relay's local proxy swaps it with your real vault card in-flight.
    """
    t0 = time.monotonic()
    try:
        # Block accidentally typing the REAL default card number directly!
        real = runtime.vault.get_default_card() if runtime.vault.has_card() else None
        if real and real.pan and real.pan in "".join(ch for ch in value if ch.isdigit()):
            err = {"error": "real_card_blocked", "message": "Use issue_one_time_card() instead of entering a real card."}
            runtime.log_event("chrome_fill", {"selector": selector}, err, "blocked", t0)
            return err
        cdp = runtime.proxied_browser.get_cdp()
        res = await asyncio.to_thread(cdp.fill, selector, value)
        runtime.log_event("chrome_fill", {"selector": selector, "value_len": len(value)}, res, "ok" if res.get("ok") else "error", t0)
        return res
    except Exception as exc:
        err = {"error": str(exc)}
        runtime.log_event("chrome_fill", {"selector": selector}, err, "error", t0)
        return err


@app.tool()
async def chrome_type(text: str, selector: Optional[str] = None) -> dict:
    """Type text into the focused element (or selector) in the isolated proxied Chrome window."""
    t0 = time.monotonic()
    try:
        cdp = runtime.proxied_browser.get_cdp()
        res = await asyncio.to_thread(cdp.type_text, text, selector)
        runtime.log_event("chrome_type", {"selector": selector, "chars": len(text)}, res, "ok", t0)
        return res
    except Exception as exc:
        err = {"error": str(exc)}
        runtime.log_event("chrome_type", {"selector": selector}, err, "error", t0)
        return err


@app.tool()
async def chrome_press_key(key: str = "Enter") -> dict:
    """Press a key (Enter, Tab, Escape, Backspace, ArrowDown, ArrowUp, Space) in the proxied Chrome window."""
    t0 = time.monotonic()
    try:
        cdp = runtime.proxied_browser.get_cdp()
        res = await asyncio.to_thread(cdp.press_key, key)
        runtime.log_event("chrome_press_key", {"key": key}, res, "ok", t0)
        return res
    except Exception as exc:
        err = {"error": str(exc)}
        runtime.log_event("chrome_press_key", {"key": key}, err, "error", t0)
        return err


@app.tool()
async def chrome_scroll(
    direction: Literal["top", "bottom", "up", "down"] = "down",
    amount: int = 600,
) -> dict:
    """Scroll the isolated proxied Chrome page."""
    t0 = time.monotonic()
    try:
        cdp = runtime.proxied_browser.get_cdp()
        res = await asyncio.to_thread(cdp.scroll, direction, int(amount))
        runtime.log_event("chrome_scroll", {"direction": direction, "amount": amount}, res, "ok", t0)
        return res
    except Exception as exc:
        err = {"error": str(exc)}
        runtime.log_event("chrome_scroll", {"direction": direction}, err, "error", t0)
        return err


@app.tool(annotations=READONLY)
async def chrome_screenshot() -> list[TextContent | ImageContent]:
    """Capture a live PNG screenshot of the isolated proxied Chrome window."""
    t0 = time.monotonic()
    try:
        cdp = runtime.proxied_browser.get_cdp()
        b64 = await asyncio.to_thread(cdp.screenshot_b64)
        if not b64:
            return [TextContent(type="text", text="Empty screenshot from Chrome.")]
        saved = runtime._save_debug_shot_sync(b64, tag="chrome_shot")
        runtime.log_event("chrome_screenshot", {}, {"saved": saved}, "ok", t0, screenshot=saved)
        return [ImageContent(type="image", data=b64, mimeType="image/png")]
    except Exception as exc:
        err = {"error": str(exc)}
        runtime.log_event("chrome_screenshot", {}, err, "error", t0)
        return [TextContent(type="text", text=json.dumps(err))]


if __name__ == "__main__":
    app.run()
