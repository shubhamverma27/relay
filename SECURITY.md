# Security Policy

Relay is an **open-source local checkout MCP server**. Please treat payment credentials with extreme care.

## Threat Model & Protections

- **Encrypted at rest:** Local cards are stored in `~/.relay/vault.bin` encrypted with Windows DPAPI (`crypt32.CryptProtectData`, bound to the current Windows user). On non-Windows systems, Relay falls back to `Scrypt` + `AES-256-GCM` using `RELAY_VAULT_PASSPHRASE`.
- **Hard MCP boundary:** Raw Obscura tools (`browser_evaluate`, cookies, storage state, console logs, network logs) are **never** exposed to MCP agents.
- **Post-autofill lockout:** Once `payment_pay()` begins injecting credentials, `payment_locked` blocks `browser_snapshot`, `browser_markdown`, `browser_screenshot`, and DOM interaction tools until the session is reset or navigated away (closing the locked page first).
- **Output scrubbing:** `lab/redact.py` strips PAN patterns, long substrings, expiry dates, labeled CVVs, and credential-like key/value pairs from tool responses and local activity logs.
- **Visual masking:** Filled payment inputs receive `-webkit-text-security: disc` plus transparent/blurred text styling prior to submission.
- **Handover isolation:** While `request_handover()` or manual takeover is active, the agent is locked out so passwords, OTPs, and 3DS inputs entered in the Admin Portal are never logged or visible to the agent.

## Known Risks & Recommendations

1. **Auto-submit + prompt injection:** Enabling `auto_submit` without a per-order human approval popup means a prompt-injected merchant page could trigger `payment_pay()`. Use `dry_run`, a strict `max_amount`, `allowed_origins`, or a **single-use / virtual card** for live testing.
2. **CVV storage:** For a hosted/production service, **do not** store raw PAN/CVV yourself — use a PCI-compliant vault/tokenization proxy (e.g., Evervault, Basis Theory, VGS, Skyflow) or issued virtual cards behind the same vault interface.
3. **Debug screenshots:** `save_debug_screenshots` stores PNGs locally in `~/.relay/history/screenshots/`. Disable it in **Admin Portal → Settings & Guardrails** once debugging is complete.
4. **Cross-origin payment iframes:** Merchants using cross-origin PCI iframes (e.g., Stripe Elements, Razorpay, Adyen) cannot be filled via Obscura's top-frame DOM context yet; Relay reports `iframe_checkout_not_supported`.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities. Report privately via GitHub Security Advisories or contact the repository maintainers directly with reproduction steps (using synthetic test cards only — never send real card details).
