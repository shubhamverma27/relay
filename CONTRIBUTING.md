# Contributing to Relay

Thanks for helping build an open, privacy-preserving checkout layer for AI agents!

## Development Setup

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Set `OBSCURA_BIN` to your extracted `obscura` executable path to run live integration tests:

```powershell
$env:OBSCURA_BIN = "C:/path/to/obscura.exe"
.venv\Scripts\python.exe -X utf8 lab\test_relay_server.py
.venv\Scripts\python.exe -X utf8 lab\test_admin_and_handover.py
```

## Security Rules for Pull Requests

- **Never** commit real card numbers, CVVs, `vault.bin`, `admin_token`, `bridge.json`, `events.jsonl`, or screenshots.
- Use only synthetic test cards (e.g. `4242424242424242`) in tests, docs, and screenshots.
- Keep `browser_evaluate`, cookies, storage state, and raw network logs **unexposed** from the agent-facing MCP tool list.
- Any new MCP tool that returns page text must pass output through `redact.py` and respect `payment_locked` / `handover_active`.
- Keep the Windows Admin Portal and Setup GUI runnable with Python stdlib only on Windows.

## Ideas Welcome

- Pluggable `VaultProvider` backends (`RemoteVault`, OS Keychain on macOS/Linux, virtual card issuers)
- Playwright / CDP browser adapter fallback for cross-origin PCI iframe checkouts
- Optional per-order confirmation policies and webhook notifications
- Automated UI refinements exported from Stitch / Figma
