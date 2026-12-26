"""Defense-in-depth redaction for text and structured outputs sent to MCP agents.

Even though sensitive payment pages are locked out from reads and screenshots
after autofill, every text/object response passes through this scrubber so raw
card numbers, CVVs, or expiries cannot accidentally echo back to the agent.
"""
from __future__ import annotations

import re
from typing import Any, Optional

from vault_store import CardRecord, luhn_ok

REDACTED = "[REDACTED]"

# Matches potential 13-19 digit PANs with optional spaces or hyphens.
_PAN_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")

# Matches labeled CVV/CVC/CSC/security code values.
_LABELED_CVV_RE = re.compile(
    r"(?i)(\b(?:cvv2?|cvc2?|csc|security\s*code|verification\s*code)\b[\s:=\"']*)(\d{3,4})\b"
)

# Matches labeled expiry dates.
_LABELED_EXP_RE = re.compile(
    r"(?i)(\b(?:exp(?:iry|iration)?(?:\s*date)?|valid\s*thru)\b[\s:=\"']*)(\d{1,2}\s*[/\-]\s*(?:\d{2}|\d{4}))\b"
)

# Matches JSON/attribute assignments that could expose sensitive values (including escaped JSON strings).
_KV_SECRET_RE = re.compile(
    r'(?i)((?:\\?["\'])?(?:cc-?number|card[_-]?number|pan|cvv2?|cvc2?|csc|security[_-]?code|cc-?csc|cc-?exp)(?:\\?["\'])?\s*[:=]\s*(?:\\?["\'])?)([^"\',}\s>\\]{3,24})'
)


def _pan_regex(pan: str) -> re.Pattern[str]:
    digits = re.sub(r"\D", "", pan)
    pattern = r"[\s\-]*".join(re.escape(d) for d in digits)
    return re.compile(r"(?<!\d)" + pattern + r"(?!\d)")


def looks_like_card_number(text: str) -> bool:
    if not text:
        return False
    for m in _PAN_CANDIDATE_RE.finditer(text):
        digits = re.sub(r"\D", "", m.group(0))
        if 13 <= len(digits) <= 19 and luhn_ok(digits):
            return True
    return False


def scrub_text(text: str, card: Optional[CardRecord] = None) -> str:
    if not text:
        return text
    out = text

    if card is not None and card.pan:
        digits = re.sub(r"\D", "", card.pan)
        if len(digits) >= 12:
            out = _pan_regex(digits).sub(REDACTED, out)
            # Also redact long contiguous substrings (first 12 / first 8) if echoed.
            for size in (12, 10, 8):
                if len(digits) > size:
                    prefix = digits[:size]
                    out = _pan_regex(prefix).sub(REDACTED, out)
                    middle_start = (len(digits) - size) // 2
                    mid = digits[middle_start : middle_start + size]
                    if mid != prefix:
                        out = _pan_regex(mid).sub(REDACTED, out)
        if card.expiry_month and card.expiry_year:
            mm = re.escape(card.expiry_month)
            yy = re.escape(card.expiry_year[-2:])
            yyyy = re.escape(card.expiry_year)
            out = re.sub(
                rf"(?i)(?<!\d){mm}\s*[/\-]\s*(?:{yyyy}|{yy})(?!\d)",
                REDACTED,
                out,
            )

    # Scrub any other Luhn-valid PAN sequences.
    def _mask_pan(match: re.Match[str]) -> str:
        digits = re.sub(r"\D", "", match.group(0))
        if 13 <= len(digits) <= 19 and luhn_ok(digits):
            return REDACTED
        return match.group(0)

    out = _PAN_CANDIDATE_RE.sub(_mask_pan, out)
    out = _LABELED_CVV_RE.sub(r"\1" + REDACTED, out)
    out = _LABELED_EXP_RE.sub(r"\1" + REDACTED, out)
    out = _KV_SECRET_RE.sub(r"\1" + REDACTED, out)
    return out


def scrub_obj(obj: Any, card: Optional[CardRecord] = None) -> Any:
    if isinstance(obj, str):
        return scrub_text(obj, card)
    if isinstance(obj, list):
        return [scrub_obj(item, card) for item in obj]
    if isinstance(obj, dict):
        return {k: scrub_obj(v, card) for k, v in obj.items()}
    return obj
