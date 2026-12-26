# Relay

**Zero-leak checkout MCP server for any AI agent — supporting both Headless Obscura mode and Local Proxied Chrome + One-Time Token mode.**

[![License](https://img.shields.io/badge/license-Apache--2.0-22c55e.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.11%2B-38bdf8.svg)](pyproject.toml)
[![MCP](https://img.shields.io/badge/MCP-1.29-a855f7.svg)](https://modelcontextprotocol.io)
[![Website](https://img.shields.io/badge/website-live-0d9488.svg)](https://shubhamverma27.github.io/relay/)

**Live site:** [shubhamverma27.github.io/relay](https://shubhamverma27.github.io/relay/)

Relay lets MCP-compatible agents (**ChatGPT Desktop**, **Claude Desktop**, **Claude Code**, **Cursor**, **Windsurf**, and custom MCP agents) browse real merchants and complete card checkouts **without ever seeing, reading, or screenshotting your card number, CVV, expiry, or account passwords**.

---

## Two Checkout Flows (Configurable in Guardrails)

Switch between flows anytime inside the **Companion Portal → Guardrails** (or enable **Both Flows**):

| Flow | Best For | How It Works |
| --- | --- | --- |
| **Flow A · Obscura Headless** (`obscura_inject`) | Lightweight headless checkouts, minimal setup, no Chrome needed | Relay wraps [Obscura](https://github.com/hpk-labs/obscura). Agent calls `payment_pay()`, Relay injects & visually masks your real default card directly in the DOM, hard-locks snapshots/screenshots, and polls confirmation adaptively. |
| **Flow B · Local Proxied Chrome + One-Time Token** (`token_proxy`) | Full real Chrome compatibility, visible checkout window, sites that need standard Chromium | Relay auto-launches an **isolated Chrome/Edge/Brave/Chromium** window routed through Relay's local proxy (`127.0.0.1:8888`) with scoped leaf-cert TLS trust (`--ignore-certificate-errors-spki-list`). Relay drives Chrome directly via **built-in zero-dependency CDP tools (`chrome_*`)** — no computer-control plugin or Playwright required. Agent calls `issue_one_time_card(merchant_origin)`, types only a **single-use fake token card**, and the proxy swaps it for your real card in-flight, burns the token, and scrubs the response. |
| **Both Flows Enabled** (`both`) | Testing and power users | Agents can use either `payment_pay()` (Obscura) or `launch_proxied_browser` + `chrome_*` + `issue_one_time_card` (local Chrome + proxy). |

```mermaid
flowchart LR
    Agent["AI Agent (MCP Client)"] -->|"MCP stdio"| Relay["Relay MCP Server"]
    Relay -->|"Flow A: allowed tools + redaction"| Obscura["Obscura Headless Browser"]
    Relay -->|"Flow B: built-in CDP (chrome_*)"| Chrome["Isolated Local Chrome"]
    Chrome -->|"HTTPS via 127.0.0.1:8888"| Proxy["Local Detokenization Proxy"]
    Vault["Encrypted Local Vault - DPAPI / AES-GCM"] -.->|"Inject & mask"| Obscura
    Vault -.->|"Swap one-time token in-flight"| Proxy
    Owner["Owner"] -->|"Cards, Logs & Handover"| Portal["Companion Portal - 127.0.0.1:8787"]
```

---

## Features

- **Zero-Leak Security Boundary:** Real PAN, CVV, and expiry never enter LLM context. `browser_evaluate`, cookies, storage state, console logs, and raw network logs are never exposed to the agent.
- **Built-in Chrome CDP Automation (Zero Extra Deps):** Pure-Python stdlib WebSocket CDP client (`lab/cdp_client.py`) drives the isolated proxied Chrome window directly (`1280×900` default viewport, auto-follows `target="_blank"` tabs, detects SPA clickable `<div>`/`<span>` action buttons like `Add to cart` / `Place Order` / `Continue`) — no Playwright, no Node.js, no computer-control plugin.
- **One-Time Same-Site Token Cards:** Flow B mints single-use, Luhn-valid synthetic cards bound to the merchant's site (`eTLD+1` same-site matching so sibling payment/API subdomains work automatically across any merchant, while blocking cross-site phishing with `403 token_origin_mismatch`, scheme downgrades, and cross-port localhost leaks). Preserves the public 6-digit BIN by default (`token_preserve_bin`, opt-out in Guardrails) so country/network/BIN checks (RuPay, domestic Visa/MC, 15-digit Amex) pass cleanly; CVV-gated burn prevents pre-submit `/verify` calls from burning tokens early; responses are scrubbed of echoed card data.
- **Scoped Ephemeral TLS Trust:** Local CA + shared leaf key (`~/.relay/proxy_leaf_key.pem`) lets Chrome trust only the single isolated checkout window — never modifies Windows, macOS, or Linux OS trust stores or system proxies.
- **Multi-Card Encrypted Vault:** Store multiple cards locally (**Windows DPAPI** via built-in `ctypes`, zero passphrase needed; **Scrypt + AES-256-GCM** via `RELAY_VAULT_PASSPHRASE` on macOS/Linux) and choose your default card in one click.
- **Minimal-Friction OTP / Login Handover:** Agents enter normal details (**mobile number, email, shipping address, user-shared OTPs**) directly. For passwords, SSO/passkeys, bank 3DS, or CAPTCHAs, Flow A uses `request_handover()` with a **live clickable full-screen viewport** in the Companion Portal (and Flow B runs right in the visible Chrome window!).
- **Local Companion Portal (`127.0.0.1:8787`):** Offline-first UI (zero external CDNs) with **Payment Vault**, **Live Session**, **Guardrails**, and **MCP Inspector** (live scrubbed JSON logs + local debug screenshots).
- **Universal Checkout Detector:** Supports `INR`, `USD`, `EUR`, `GBP`, `JPY`, `CAD`, `AUD`, `SGD`, combined/split expiry fields, 3DS/OTP detection, receipt `order_id` extraction, and adaptive post-submit confirmation polling (`0 ms` initial check).

---

## Quick Start (Windows, macOS & Linux)

### Prerequisites
- **Python 3.11+** (with `pip`; `Tcl/Tk` optional — only for the Windows `Setup Relay.pyw` GUI)
- **For Flow A (Obscura Headless):** Extracted [Obscura](https://github.com/hpk-labs/obscura) release (`obscura.exe` + worker/DLLs on Windows, or `chmod +x obscura` on macOS/Linux)
- **For Flow B (Local Proxied Chrome):** Any Chromium-based browser (**Chrome, Edge, Brave, or Chromium**) — auto-detected on Windows, macOS, and Linux (override with `RELAY_CHROME_BIN`)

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
chmod +x /path/to/obscura   # if using Flow A
```

### 2. Add Your Cards & Choose Your Flow in the Companion Portal

**Windows (uses DPAPI — no passphrase required):**
```powershell
.venv\Scripts\python.exe start_admin.py
# Or double-click "Open Admin Portal.pyw"
```

**macOS / Linux (uses Scrypt + AES-256-GCM):**
```bash
export RELAY_VAULT_PASSPHRASE="your-strong-passphrase"
.venv/bin/python start_admin.py
```

Inside the portal:
1. **Payment Vault:** Add one or more cards and mark one as **Default**.
2. **Guardrails:** Pick **Flow A · Obscura Inject**, **Flow B · One-Time Token Proxy**, or **Both Flows Enabled**.
3. For your first live test, consider enabling **Dry run** or setting a low **Max amount limit**.

---

## Connect Your MCP Client

### ChatGPT Desktop
1. Open `Desktop prompt.example.txt` (or the auto-generated `Desktop prompt.txt` from `Setup Relay.pyw`).
2. Replace `<PATH_TO_REPO>` and `<PATH_TO_OBSCURA>` with your local paths (on macOS/Linux also add `RELAY_VAULT_PASSPHRASE` and use `.venv/bin/python`).
3. Paste into **Plugin Creator** in ChatGPT Desktop to install your personal local stdio plugin.
4. Start by asking: *"Check Relay `engine_status` and confirm which checkout flow is active."*

### Claude Desktop
Add Relay to your `claude_desktop_config.json`:
- **Windows:** `%APPDATA%\Claude\claude_desktop_config.json`
- **macOS:** `~/Library/Application Support/Claude/claude_desktop_config.json`
- **Linux:** `~/.config/Claude/claude_desktop_config.json`

**Windows:**
```json
{
  "mcpServers": {
    "relay": {
      "command": "C:\\path\\to\\relay\\.venv\\Scripts\\python.exe",
      "args": ["-X", "utf8", "C:\\path\\to\\relay\\start_mcp.py"],
      "env": {
        "OBSCURA_BIN": "C:/path/to/obscura.exe",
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
      "command": "/path/to/relay/.venv/bin/python",
      "args": ["-X", "utf8", "/path/to/relay/start_mcp.py"],
      "env": {
        "OBSCURA_BIN": "/path/to/obscura",
        "RELAY_VAULT_PASSPHRASE": "<YOUR_VAULT_PASSPHRASE>",
        "RELAY_ALLOW_LOCALHOST": "1"
      }
    }
  }
}
```

### Claude Code (CLI)
```bash
# macOS / Linux (adapt paths on Windows)
claude mcp add relay \
  -e OBSCURA_BIN=/path/to/obscura \
  -e RELAY_VAULT_PASSPHRASE="<YOUR_VAULT_PASSPHRASE>" \
  -e RELAY_ALLOW_LOCALHOST=1 \
  -- /path/to/relay/.venv/bin/python -X utf8 /path/to/relay/start_mcp.py
```

### Cursor / Windsurf / Other MCP Clients
Use the exact same `mcpServers.relay` JSON block above in:
- **Cursor:** `~/.cursor/mcp.json` (or `.cursor/mcp.json` in a project)
- **Windsurf:** `~/.codeium/windsurf/mcp_config.json`
- **VS Code (MCP / Copilot):** `.vscode/mcp.json` (under `"servers"` instead of `"mcpServers"`)

### Handling Login, OTP & 3DS Challenges
- **Mobile number, email, shipping address, user-shared OTP:** Relay lets the agent enter these directly and click **Continue**.
- **Passwords, Google SSO / passkeys, bank 3DS, CAPTCHAs:**
  - In **Flow A (Obscura):** the agent calls `request_handover()` → open **Companion Portal → Live Session**, interact directly (or click **Full Screen**), then click **Resume Agent**.
  - In **Flow B (Local Chrome):** complete it right in the visible isolated Chrome window, then tell the agent to continue.

---

## MCP Tools Reference

| Tool | Flow | Purpose |
| --- | --- | --- |
| `engine_status` | Both | Returns active `checkout_flow`, dynamic `flow_guidance`, `proxy_url`, Obscura status, and safe vault summary |
| `browser_navigate` / `browser_snapshot` / `browser_markdown` | Flow A | Browse and read pages in Obscura (locked after autofill or during handover) |
| `browser_click` / `browser_fill` / `browser_type` / `browser_screenshot` | Flow A | Interact with non-payment fields (blocks direct card entry & post-fill screenshots) |
| `checkout_inspect` | Flow A | Detect card fields, currency/total, submit button, payment iframes, and order receipts |
| `payment_pay` / `payment_status` / `payment_reset` | Flow A | Fill & mask default card, submit if enabled, adaptively poll confirmation |
| `request_handover` / `handover_status` | Flow A | Pause agent for private password/SSO/3DS/CAPTCHA entry in Companion Portal |
| `launch_proxied_browser` / `close_proxied_browser` | Flow B | Auto-launch / clean up isolated local Chrome with proxy + scoped SPKI trust + CDP |
| `chrome_navigate` / `chrome_snapshot` / `chrome_screenshot` | Flow B | Read and navigate the isolated proxied Chrome window (zero computer-control dep) |
| `chrome_click` / `chrome_fill` / `chrome_type` / `chrome_press_key` / `chrome_scroll` | Flow B | Operate Chrome directly via built-in stdlib CDP (blocks entering real card numbers) |
| `issue_one_time_card` | Flow B | Mint a single-use, same-site token card (BIN-preserving by default, opt-out via `token_preserve_bin`) for the proxied Chrome window |
| `list_one_time_cards` / `revoke_one_time_card` | Flow B | Inspect masked token statuses or revoke active tokens |

---

## Running Tests

Tests use an isolated temp vault and synthetic test card (`4242...`) — your `~/.relay` vault is never touched:

**Windows:**
```powershell
$env:OBSCURA_BIN = "C:/path/to/obscura.exe"
.venv\Scripts\python.exe -X utf8 lab\test_relay_server.py
.venv\Scripts\python.exe -X utf8 lab\test_admin_and_handover.py
.venv\Scripts\python.exe -X utf8 lab\test_token_proxy.py
.venv\Scripts\python.exe -X utf8 lab\test_cdp_live.py
```

**macOS / Linux:**
```bash
export OBSCURA_BIN="/path/to/obscura"
export RELAY_VAULT_PASSPHRASE="test-passphrase-value"
.venv/bin/python -X utf8 lab/test_relay_server.py
.venv/bin/python -X utf8 lab/test_admin_and_handover.py
.venv/bin/python -X utf8 lab/test_token_proxy.py
.venv/bin/python -X utf8 lab/test_cdp_live.py
```

---

## Security & Limitations

See [SECURITY.md](SECURITY.md) for the full threat model:
- **Never commit** `.relay/`, `vault.bin`, `admin_token`, `bridge.json`, `tokens.json`, `proxy_ca*.pem`, `proxy_leaf_key.pem`, `events.jsonl`, screenshots, or `Desktop prompt.txt`.
- **Auto-submit risk:** Without a per-order confirmation prompt, prompt injection on an untrusted page could trigger `payment_pay()` or `issue_one_time_card()`. Use `max_amount`, `allowed_origins`, `dry_run`, or a **virtual/single-use card**.
- **Hosted/cloud deployments:** Never store raw PAN/CVV on your own servers — swap in a PCI-compliant vault/tokenization proxy (e.g., Evervault, Basis Theory, VGS, Skyflow).
- **Flow A cross-origin PCI iframes:** Stripe Elements / Razorpay / Adyen iframes cannot be filled from Obscura's top-frame context yet — use **Flow B (Local Proxied Chrome + One-Time Token)** for full Chromium compatibility.

## License

[Apache License 2.0](LICENSE)
