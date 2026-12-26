"""Zero-dependency localhost Chrome DevTools Protocol (CDP) client for Relay Flow B.

Connects to the isolated proxied Chrome/Edge/Brave/Chromium instance launched by
ProxiedBrowserSession using Python stdlib only (no Playwright, no websockets pkg).
"""
from __future__ import annotations

import base64
import json
import os
import socket
import struct
import threading
import time
import urllib.parse
import urllib.request
from typing import Any, Optional


class _LocalWebSocket:
    """Minimal RFC 6455 client strictly for ws://127.0.0.1 CDP endpoints."""

    def __init__(self, ws_url: str, timeout: float = 20.0):
        p = urllib.parse.urlsplit(ws_url)
        if p.scheme != "ws" or p.hostname not in ("127.0.0.1", "localhost"):
            raise ValueError("CDP WebSocket must be a localhost ws:// URL.")
        self.sock = socket.create_connection((p.hostname, p.port or 80), timeout=timeout)
        self.sock.settimeout(timeout)
        path = urllib.parse.urlunsplit(("", "", p.path or "/", p.query, ""))
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {p.hostname}:{p.port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        ).encode("ascii")
        self.sock.sendall(req)

        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError("CDP WebSocket handshake closed.")
            buf += chunk
        head, self._leftover = buf.split(b"\r\n\r\n", 1)
        if b"101 " not in head.splitlines()[0]:
            raise ConnectionError(f"CDP WebSocket rejected: {head.splitlines()[0]!r}")
        self._lock = threading.Lock()

    def _recv_exact(self, n: int) -> bytes:
        out = bytearray()
        if self._leftover:
            take = min(n, len(self._leftover))
            out.extend(self._leftover[:take])
            self._leftover = self._leftover[take:]
        while len(out) < n:
            chunk = self.sock.recv(min(65536, n - len(out)))
            if not chunk:
                raise ConnectionError("CDP WebSocket disconnected.")
            out.extend(chunk)
        return bytes(out)

    def send_text(self, text: str) -> None:
        payload = text.encode("utf-8")
        mask = os.urandom(4)
        header = bytearray([0x81])  # FIN + text frame
        length = len(payload)
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        header.extend(mask)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        with self._lock:
            self.sock.sendall(bytes(header) + masked)

    def recv_text(self) -> str:
        chunks: list[bytes] = []
        while True:
            b1, b2 = self._recv_exact(2)
            fin = (b1 & 0x80) != 0
            opcode = b1 & 0x0F
            masked = (b2 & 0x80) != 0
            length = b2 & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._recv_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._recv_exact(8))[0]
            mask = self._recv_exact(4) if masked else b""
            data = self._recv_exact(length) if length else b""
            if masked:
                data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
            if opcode == 0x8:  # close
                raise ConnectionError("CDP WebSocket closed by Chrome.")
            if opcode == 0x9:  # ping -> pong
                pong = bytearray([0x8A, 0x80 | min(len(data), 125)])
                m = os.urandom(4)
                pong.extend(m)
                pong.extend(bytes(b ^ m[i % 4] for i, b in enumerate(data[:125])))
                with self._lock:
                    self.sock.sendall(bytes(pong))
                continue
            if opcode in (0x1, 0x0):
                chunks.append(data)
                if fin:
                    return b"".join(chunks).decode("utf-8", errors="replace")

    def close(self) -> None:
        try:
            self.sock.close()
        except Exception:
            pass


_SNAPSHOT_JS = r"""((maxChars) => {
  const clean = s => (s || '').replace(/\s+/g, ' ').trim();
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
  const labels = Array.from(document.querySelectorAll('label'));
  const ACTION_RE = /^(add to cart|buy now|buy at [₹$€£\d,.]+|place order|proceed( to (checkout|pay|buy))?|continue|checkout|login|log in|sign in|request otp|verify( otp)?|submit|pay( now| [₹$€£\d,.]+)?|apply( coupon)?|confirm( order)?|use email(-id)?|next|save|deliver here)$/i;
  const hasClickHandler = e => {
    if (typeof e.onclick === 'function') return true;
    try {
      for (const k of Object.keys(e)) {
        if (k.startsWith('__reactProps') && e[k] && typeof e[k].onClick === 'function') return true;
      }
    } catch {}
    return false;
  };

  const modal = Array.from(document.querySelectorAll('[role="dialog"], [aria-modal="true"], dialog[open]')).find(visible);
  const inModal = e => modal && modal.contains(e);

  const candidates = [];
  const seenEls = new Set();
  const addCand = (e, synthetic) => {
    if (!e || seenEls.has(e) || !visible(e)) return;
    seenEls.add(e);
    candidates.push({ e, synthetic });
  };

  for (const e of document.querySelectorAll('a[href], button, input, select, textarea, [role="button"]')) {
    addCand(e, false);
  }
  // Detect SPA/React-Native-Web clickable <div>/<span> controls (e.g. Flipkart Add to cart / Place Order / Use Email-ID).
  for (const e of document.querySelectorAll('div, span')) {
    if (seenEls.has(e) || !visible(e)) continue;
    const raw = clean(e.innerText || e.textContent || '');
    if (!raw || raw.length < 2 || raw.length > 32) continue;
    if (e.children.length > 2) continue;
    const isAction = ACTION_RE.test(raw);
    const hasHandler = hasClickHandler(e);
    if (!isAction) continue;
    // Prefer the deepest matching element unless this node itself owns a click handler and no child does.
    const childMatches = Array.from(e.children).some(ch => {
      const ct = clean(ch.innerText || ch.textContent || '');
      return ct && ct === raw && (ACTION_RE.test(ct) || hasClickHandler(ch));
    });
    if (childMatches && !hasHandler) continue;
    if (e.closest && e.closest('a[href], button, [role="button"]')) continue;
    addCand(e, true);
  }

  const labelFor = e => {
    const l = labels.find(x => (e.id && attr(x, 'for') === e.id) || x.contains(e));
    return clean(l ? l.textContent : (attr(e, 'aria-label') || e.placeholder || e.innerText || e.textContent || e.name || ''));
  };

  const score = (item) => {
    const e = item.e;
    const tag = e.tagName.toLowerCase();
    const lbl = labelFor(e);
    let s = 0;
    if (inModal(e)) s += 100;
    if (ACTION_RE.test(lbl)) s += 40;
    if (['input', 'select', 'textarea'].includes(tag)) s += 30;
    if (tag === 'button' || attr(e, 'role') === 'button' || item.synthetic) s += 20;
    return s;
  };
  candidates.sort((a, b) => score(b) - score(a));

  const controls = [];
  const labelCounts = new Map();
  for (const item of candidates) {
    const e = item.e;
    const tag = e.tagName.toLowerCase();
    const t = (e.type || '').toLowerCase();
    const lbl = labelFor(e).slice(0, 70);
    if (!lbl && !['input', 'textarea', 'select'].includes(tag)) continue;
    const key = (ACTION_RE.test(lbl) ? 'act:' : 'gen:') + lbl.toLowerCase();
    const count = labelCounts.get(key) || 0;
    if (lbl && count >= (ACTION_RE.test(lbl) ? 3 : 2)) continue;
    const sel = selector(e);
    if (!sel) continue;
    labelCounts.set(key, count + 1);
    controls.push({
      tag,
      type: t || (item.synthetic ? 'clickable' : undefined),
      label: (inModal(e) ? '[Modal] ' : '') + lbl,
      selector: sel,
      autocomplete: attr(e, 'autocomplete') || undefined,
    });
    if (controls.length >= 80) break;
  }

  const text = clean(document.body ? document.body.innerText : '').slice(0, maxChars);
  return {
    origin: location.origin,
    url: location.href.slice(0, 300),
    title: clean(document.title).slice(0, 120),
    controls,
    text,
  };
})"""

_FILL_JS = r"""((sel, val) => {
  const el = document.querySelector(sel);
  if (!el) return { ok: false, error: 'Element not found: ' + sel };
  el.scrollIntoView && el.scrollIntoView({ block: 'center' });
  el.focus && el.focus();
  if (el.tagName === 'SELECT') {
    const target = String(val).trim();
    const opts = Array.from(el.options);
    const match = opts.find(o => o.value === target || o.text.trim() === target || o.value === target.replace(/^0+/, ''));
    if (!match) return { ok: false, error: 'Option not found: ' + target };
    el.value = match.value;
  } else {
    const proto = Object.getOwnPropertyDescriptor(
      el.tagName === 'TEXTAREA' ? window.HTMLTextAreaElement.prototype : window.HTMLInputElement.prototype,
      'value'
    );
    if (proto && proto.set) proto.set.call(el, val);
    else el.value = val;
  }
  el.dispatchEvent(new Event('input', { bubbles: true }));
  el.dispatchEvent(new Event('change', { bubbles: true }));
  el.dispatchEvent(new KeyboardEvent('keyup', { bubbles: true }));
  return { ok: true, tag: el.tagName.toLowerCase() };
})"""

_CENTER_AND_CLICK_JS = r"""((sel) => {
  const el = document.querySelector(sel);
  if (!el) return { ok: false, error: 'Element not found: ' + sel };
  el.scrollIntoView && el.scrollIntoView({ block: 'center' });
  const r = el.getBoundingClientRect();
  return { ok: true, x: Math.round(r.left + r.width / 2), y: Math.round(r.top + r.height / 2), tag: el.tagName.toLowerCase() };
})"""

_KEY_CODES = {
    "Enter": (13, "\r"),
    "Tab": (9, "\t"),
    "Escape": (27, ""),
    "Backspace": (8, ""),
    "ArrowDown": (40, ""),
    "ArrowUp": (38, ""),
    "Space": (32, " "),
}


class ChromeCDP:
    """High-level CDP driver attached to a single page target on 127.0.0.1:<cdp_port>."""

    def __init__(self, cdp_port: int):
        self.cdp_port = int(cdp_port)
        self._msg_id = 0
        self._ws: Optional[_LocalWebSocket] = None
        self._lock = threading.Lock()

    def _list_pages(self) -> list[dict]:
        with urllib.request.urlopen(f"http://127.0.0.1:{self.cdp_port}/json/list", timeout=2) as r:
            targets = json.loads(r.read().decode("utf-8"))
        return [t for t in targets if t.get("type") == "page" and t.get("webSocketDebuggerUrl")]

    def _discover_ws_url(self) -> str:
        last_err = None
        for _ in range(25):
            try:
                pages = self._list_pages()
                if pages:
                    return pages[0]["webSocketDebuggerUrl"]
            except Exception as exc:
                last_err = exc
            time.sleep(0.2)
        raise RuntimeError(f"Could not connect to Chrome DevTools on port {self.cdp_port}: {last_err}")

    def _ensure_ws(self) -> _LocalWebSocket:
        if self._ws is None:
            self._ws = _LocalWebSocket(self._discover_ws_url(), timeout=20.0)
        return self._ws

    def call(self, method: str, params: Optional[dict] = None, timeout: float = 20.0) -> dict:
        with self._lock:
            ws = self._ensure_ws()
            self._msg_id += 1
            cid = self._msg_id
            ws.send_text(json.dumps({"id": cid, "method": method, "params": params or {}}))
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                raw = ws.recv_text()
                msg = json.loads(raw)
                if msg.get("id") == cid:
                    if "error" in msg:
                        raise RuntimeError(msg["error"].get("message", str(msg["error"])))
                    return msg.get("result") or {}
            raise TimeoutError(f"CDP timeout waiting for {method}")

    def close(self) -> None:
        if self._ws:
            self._ws.close()
            self._ws = None

    def evaluate(self, expression: str, timeout: float = 15.0) -> Any:
        res = self.call(
            "Runtime.evaluate",
            {"expression": expression, "returnByValue": True, "awaitPromise": True},
            timeout=timeout,
        )
        if res.get("exceptionDetails"):
            raise RuntimeError(res["exceptionDetails"].get("text", "JS evaluation error"))
        return (res.get("result") or {}).get("value")

    def navigate(self, url: str) -> dict:
        res = self.call("Page.navigate", {"url": url})
        # Wait briefly for document readyState.
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            try:
                state = self.evaluate("document.readyState")
                if state in ("interactive", "complete"):
                    break
            except Exception:
                pass
            time.sleep(0.25)
        return {"url": url, "frameId": res.get("frameId")}

    def snapshot(self, max_chars: int = 3500) -> dict:
        return self.evaluate(f"({_SNAPSHOT_JS})({int(max_chars)})")

    def fill(self, selector: str, value: str) -> dict:
        return self.evaluate(f"({_FILL_JS})({json.dumps(selector)}, {json.dumps(value)})")

    def click(self, selector: str) -> dict:
        before_ids = set()
        try:
            before_ids = {p["id"] for p in self._list_pages()}
        except Exception:
            pass
        info = self.evaluate(f"({_CENTER_AND_CLICK_JS})({json.dumps(selector)})")
        if not info or not info.get("ok"):
            return info or {"ok": False, "error": "Element not found"}
        x, y = info["x"], info["y"]
        self.call("Input.dispatchMouseEvent", {"type": "mousePressed", "x": x, "y": y, "button": "left", "clickCount": 1})
        self.call("Input.dispatchMouseEvent", {"type": "mouseReleased", "x": x, "y": y, "button": "left", "clickCount": 1})
        time.sleep(0.45)
        # Auto-follow target="_blank" product tabs (common on Flipkart/Amazon).
        switched_url = None
        try:
            after_pages = self._list_pages()
            new_pages = [p for p in after_pages if p["id"] not in before_ids]
            if new_pages:
                newest = new_pages[0]
                with self._lock:
                    if self._ws:
                        self._ws.close()
                    self._ws = _LocalWebSocket(newest["webSocketDebuggerUrl"], timeout=20.0)
                switched_url = newest.get("url")
                time.sleep(0.5)
        except Exception:
            pass
        out = {"ok": True, "selector": selector, "x": x, "y": y, "tag": info.get("tag")}
        if switched_url:
            out["switched_to_new_tab"] = switched_url
        return out

    def type_text(self, text: str, selector: Optional[str] = None) -> dict:
        if selector:
            self.evaluate(f"(() => {{ const e = document.querySelector({json.dumps(selector)}); if (e) e.focus(); }})()")
        self.call("Input.insertText", {"text": text})
        return {"ok": True, "chars": len(text)}

    def press_key(self, key: str) -> dict:
        code, txt = _KEY_CODES.get(key, (0, ""))
        self.call("Input.dispatchKeyEvent", {"type": "keyDown", "key": key, "windowsVirtualKeyCode": code, "text": txt})
        self.call("Input.dispatchKeyEvent", {"type": "keyUp", "key": key, "windowsVirtualKeyCode": code})
        return {"ok": True, "key": key}

    def scroll(self, direction: str = "down", amount: int = 600) -> dict:
        dy = amount if direction == "down" else (-amount if direction == "up" else 0)
        if direction == "top":
            self.evaluate("window.scrollTo(0, 0)")
        elif direction == "bottom":
            self.evaluate("window.scrollTo(0, document.body.scrollHeight)")
        else:
            self.evaluate(f"window.scrollBy(0, {int(dy)})")
        return {"ok": True, "direction": direction}

    def screenshot_b64(self) -> str:
        res = self.call("Page.captureScreenshot", {"format": "png"})
        return res.get("data", "")
