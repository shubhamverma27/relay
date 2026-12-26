## Summary
Describe what changed and why.

## Security Checklist
- [ ] No real card details, credentials, tokens, screenshots, or local paths are included.
- [ ] `browser_evaluate`, cookies, storage state, and raw network logs remain unexposed to MCP agents.
- [ ] Any new text-returning MCP tool passes output through `redact.py` and respects `payment_locked` / `handover_active`.
- [ ] Tests use synthetic test cards only (`4242...`) and an isolated temp vault directory.

## Testing
List the commands you ran and their results.
