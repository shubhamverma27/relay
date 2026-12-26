# Relay

**Zero-leak checkout MCP server for any AI agent — powered by [Obscura](https://github.com/hpk-labs/obscura) and an encrypted local card vault.**

[![License](https://img.shields.io/badge/license-Apache--2.0-22c55e.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.11%2B-38bdf8.svg)](pyproject.toml)
[![MCP](https://img.shields.io/badge/MCP-1.29-a855f7.svg)](https://modelcontextprotocol.io)
[![Website](https://img.shields.io/badge/website-live-0d9488.svg)](https://shubhamverma27.github.io/relay/)

**Live site:** [shubhamverma27.github.io/relay](https://shubhamverma27.github.io/relay/)

Relay lets MCP-compatible agents (ChatGPT Desktop, Claude Desktop, Cursor, custom agents) browse merchants, manage carts, and complete card checkouts **without ever seeing, reading, or screenshotting your card number, CVV, expiry, or account passwords**.

---

## How It Works

```mermaid
flowchart LR
    Agent["AI Agent (MCP Client)"] -->|"MCP stdio"| Proxy["Relay MCP Proxy"]
    Proxy -->|"Allowed tools + redaction"| Obscura["Obscura Browser"]
    Proxy -->|"payment_pay"| Vault["Encrypted Local Vault - DPAPI / AES-GCM"]
    Vault -.->|"Inject & mask directly"| Obscura
    Owner["Owner"] -->|"Cards, Logs & Handover"| Portal["Local Admin Portal - 127.0.0.1:8787"]
    Portal -->|"Tokenized bridge"| Proxy
```

1. **Agent browses freely** (`browser_navigate`, `browser_snapshot`, `browser_click`, `browser_fill`, `browser_screenshot`).
2. **Normal inputs stay frictionless** — agents enter mobile numbers, emails, shipping addresses, and user-shared OTPs directly.
3. **Minimal-friction Handover** — for passwords, SSO/passkeys, bank 3DS, or CAPTCHAs, `request_handover()` pauses the agent so you can interact directly on a **live clickable Obscura viewport** in the local Admin Portal (or import session cookies).
4. **One-shot `payment_pay()`** — locks out agent reads/screenshots, injects your **default stored card** with native setters + visual masking (`-webkit-text-security: disc`), submits if `auto_submit` is enabled, polls the confirmation page adaptively, and returns only `{state, order_id, brand, last4, amount, currency}`.

---

## Features

- **Zero-Leak MCP Boundary:** `browser_evaluate`, cookies, storage state, console logs, and raw network requests are never exposed to the agent.
- **Multi-Card Encrypted Vault:** Save multiple cards locally (Windows DPAPI via built-in `ctypes`, zero extra deps on Windows; Scrypt + AES-256-GCM fallback elsewhere) and pick your default card from the web portal.
- **Local Companion Portal:** Offline-first UI (`Open Admin Portal.pyw` / `start_admin.py`) with zero external CDN dependencies:
  - **Payment Vault (first tab)** — tactile multi-card tiles, one-click default switching, add/delete, and inline local Edit & Reveal.
  - **Live Session** — clickable Obscura viewport with **Full Screen mode** (`Esc` to exit), modal-first controls, React input sync, cookie/storage import, and **Resume Agent**.
  - **Guardrails** — `Auto-Submit` vs `Dry Run` mode cards, spending limit presets, post-submit adaptive wait slider, domain allowlist chips, and debug screenshot toggle.
  - **MCP Inspector** — split live stream of scrubbed request/response JSON, latencies, status pills, and local debug screenshots.
  - **Persistent Left Rail** — always-visible MCP session status (`CONNECTED` / `HANDOVER` / `LOCKED` / `OFFLINE`) and **Abort Session** kill switch.
- **Universal Checkout Detector:** Supports `INR`, `USD`, `EUR`, `GBP`, `JPY`, `CAD`, `AUD`, `SGD`, combined (`MM/YY`, `MM/YYYY`, `MMYY`) or split `<input>`/`<select>` expiry fields, 3DS/OTP detection, receipt `order_id` extraction, and cross-origin payment iframe detection.
- **Adaptive Confirmation Polling:** Checks immediately (`0 ms`) after submit and backs off up to `confirm_wait_seconds` (default `12s`); `payment_status()` re-inspects the live page on slow gateways.

---

## Quick Start (Windows, macOS & Linux)

### Prerequisites
- Python 3.11+ (with `pip`; `Tcl/Tk` optional — only needed for the Windows `Setup Relay.pyw` GUI)
- Extracted [Obscura](https://github.com/hpk-labs/obscura) release for your OS (`obscura.exe` alongside its worker & DLLs on Windows, or `chmod +x obscura` on macOS/Linux)

### 1. Clone & Install

**Windows (PowerShell):**
```powershell
git clone https://github.com/shubhamverma27/relay.git
cd relay
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
```
*(Optional GUI: open `Setup Relay.pyw` with `pythonw.exe`, select `obscura.exe`, and click **Install and test Relay**.)*

**macOS / Linux:**
```bash
git clone https://github.com/shubhamverma27/relay.git
cd relay
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
chmod +x /path/to/obscura
```

### 2. Add Your Cards in the Companion Portal

- **Windows:** Double-click `Open Admin Portal.pyw`, or run `.venv\Scripts\python.exe start_admin.py` (uses **Windows DPAPI** — no passphrase required).
- **macOS / Linux:** Set a vault passphrase (8+ characters, encrypts `~/.relay/vault.bin` with **Scrypt + AES-256-GCM**) and launch the portal:
  ```bash
  export RELAY_VAULT_PASSPHRASE="your-strong-passphrase"
  .venv/bin/python start_admin.py
  ```

In the portal, open **Payment Vault** to add one or more cards, and for your first live test enable **Dry run** or set a low **Max amount limit** under **Guardrails**.

### 3. Connect Your MCP Client

Add Relay as a local stdio MCP server (see `Desktop prompt.example.txt` for a ChatGPT Desktop prompt template).

**Windows:**
```json
{
  "mcpServers": {
    "relay": {
      "command": "<PATH_TO_REPO>\\.venv\\Scripts\\python.exe",
      "args": ["-X", "utf8", "<PATH_TO_REPO>\\start_mcp.py"],
      "env": {
        "OBSCURA_BIN": "<PATH_TO_OBSCURA>/obscura.exe",
        "RELAY_ALLOW_LOCALHOST": "1"
      }
    }
  }
}
```

**macOS / Linux:**
```json
{
  "mcpServers": {
    "relay": {
      "command": "<PATH_TO_REPO>/.venv/bin/python",
      "args": ["-X", "utf8", "<PATH_TO_REPO>/start_mcp.py"],
      "env": {
        "OBSCURA_BIN": "<PATH_TO_OBSCURA>/obscura",
        "RELAY_VAULT_PASSPHRASE": "<YOUR_VAULT_PASSPHRASE>",
        "RELAY_ALLOW_LOCALHOST": "1"
      }
    }
  }
}
```

---

## MCP Tools

| Tool | Purpose |
| --- | --- |
| `engine_status` | Obscura status, lock/handover state, and non-sensitive vault summary |
| `browser_navigate` | Navigate to any HTTPS URL (or `localhost` for testing) |
| `browser_snapshot` / `browser_markdown` | Sanitized page view (blocked while locked or in handover) |
| `browser_screenshot` | PNG capture **before** autofill/handover (hard-blocked once locked) |
| `browser_click` / `browser_fill` / `browser_type` | Interact with non-payment fields (blocks card numbers & payment fields) |
| `checkout_inspect` | Detect card fields, totals, currency, submit button, and payment iframes |
| `payment_pay` | Fill & mask default card from vault, submit if enabled, confirm adaptively |
| `payment_status` | Re-check live confirmation page and return `state` + `order_id` |
| `payment_reset` | Close locked checkout page and return to `idle` |
| `request_handover` / `handover_status` | Pause agent for private login/SSO/3DS/CAPTCHA in the Admin Portal |
| `issue_one_time_card` | **Flow B:** Mint a single-use token card bound to one merchant origin for an agent's own browser |
| `list_one_time_cards` / `revoke_one_time_card` | Inspect masked token card statuses or revoke active tokens |

### Flow B (One-Time Token Proxy) — HTTP vs. HTTPS

- **Plain HTTP (`localhost` / `127.0.0.1`):** Works out of the box. Pass `--proxy-bypass-list="<-loopback>"` so Chrome routes loopback traffic through `127.0.0.1:8888`.
- **HTTPS merchants (e.g. live stores):** Requires a **dedicated browser session with scoped certificate trust** for Relay's local CA (`~/.relay/proxy_ca.pem`), generated via **Admin Portal → Guardrails → Generate Local CA** (or automatically when `issue_one_time_card` is called for an `https://` origin). Do **not** install the CA or proxy system-wide — launch an isolated browser profile instead:

```powershell
# Windows (same flags work on macOS/Linux with your Chrome/Chromium binary path)
chrome --user-data-dir="$env:TEMP\relay-agent-chrome" `
  --proxy-server="http://127.0.0.1:8888" `
  --proxy-bypass-list="<-loopback>" `
  --ignore-certificate-errors-spki-list=<SPKI_HASH>
```

---

## Running Tests

Tests run against an isolated temp vault and synthetic test card (`4242...`) — your saved `~/.relay` vault is never touched:

**Windows:**
```powershell
$env:OBSCURA_BIN = "C:/path/to/obscura.exe"
.venv\Scripts\python.exe -X utf8 lab\test_relay_server.py
.venv\Scripts\python.exe -X utf8 lab\test_admin_and_handover.py
```

**macOS / Linux:**
```bash
export OBSCURA_BIN="/path/to/obscura"
export RELAY_VAULT_PASSPHRASE="test-passphrase-value"
.venv/bin/python -X utf8 lab/test_relay_server.py
.venv/bin/python -X utf8 lab/test_admin_and_handover.py
```

---

## Security & Limitations

See [SECURITY.md](SECURITY.md) for the full threat model. Key highlights:
- **Never commit** `.relay/`, `vault.bin`, `admin_token`, `bridge.json`, `events.jsonl`, screenshots, or `Desktop prompt.txt` (all excluded by `.gitignore`).
- **Auto-submit risk:** Without a per-order approval prompt, prompt injection on untrusted pages could invoke `payment_pay()`. Use `max_amount`, `allowed_origins`, `dry_run`, or a **virtual/single-use card**.
- **Hosted/cloud version:** Do not store raw PAN/CVV on your own servers — swap in a PCI-compliant vault/tokenization proxy.
- **Cross-origin PCI iframes:** Stripe Elements / Razorpay / Adyen card iframes cannot be autofilled from top-frame Obscura context yet; Relay detects and reports `iframe_checkout_not_supported`.

---

## License

[Apache License 2.0](LICENSE)
