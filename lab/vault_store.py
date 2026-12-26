"""Encrypted local payment vault for Relay.

Uses Windows DPAPI (CryptProtectData / CryptUnprotectData) bound to the
current Windows user account so the default card can be unlocked locally
without prompting on every checkout. On non-Windows systems, falls back to
Scrypt + AES-GCM using RELAY_VAULT_PASSPHRASE.

Raw card details are NEVER returned to MCP clients; use public_status() for
agent-safe metadata.
"""
from __future__ import annotations

import ctypes
import ctypes.wintypes
import json
import os
import re
import sys
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

ENTROPY = b"relay-local-vault-v2"
AAD = b"relay/vault/v2"
DEFAULT_DIR = Path.home() / ".relay"


def detect_brand(pan: str) -> str:
    digits = re.sub(r"\D", "", pan)
    if digits.startswith("4"):
        return "Visa"
    if re.match(r"^(5[1-5]|222[1-9]|22[3-9]|2[3-6]|27[01]|2720)", digits):
        return "Mastercard"
    if re.match(r"^3[47]", digits):
        return "Amex"
    if re.match(r"^6(?:011|5|4[4-9])", digits):
        return "Discover"
    if re.match(r"^(60|6521|6522|508|81|82|353|356)", digits):
        return "RuPay"
    if re.match(r"^35(?:2[89]|[3-8])", digits):
        return "JCB"
    return "Card"


def luhn_ok(pan: str) -> bool:
    digits = re.sub(r"\D", "", pan)
    if not (12 <= len(digits) <= 19):
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def parse_expiry(expiry: str) -> tuple[str, str]:
    cleaned = expiry.strip().replace("-", "/").replace(" ", "")
    m = re.match(r"^(\d{1,2})/(\d{2}|\d{4})$", cleaned)
    if not m:
        m2 = re.match(r"^(\d{2})(\d{2}|\d{4})$", cleaned)
        if not m2:
            raise ValueError("Expiry must be MM/YY or MM/YYYY.")
        month_s, year_s = m2.group(1), m2.group(2)
    else:
        month_s, year_s = m.group(1), m.group(2)
    month = int(month_s)
    if not (1 <= month <= 12):
        raise ValueError("Expiry month must be between 01 and 12.")
    if len(year_s) == 2:
        year_s = "20" + year_s
    return f"{month:02d}", year_s


@dataclass
class CardRecord:
    id: str
    label: str
    cardholder: str
    pan: str
    expiry_month: str
    expiry_year: str
    cvv: str
    brand: str

    @property
    def last4(self) -> str:
        return self.pan[-4:]

    @property
    def expiry_mm_yy(self) -> str:
        return f"{self.expiry_month}/{self.expiry_year[-2:]}"

    @property
    def expiry_mm_yyyy(self) -> str:
        return f"{self.expiry_month}/{self.expiry_year}"

    def public_summary(self) -> dict:
        return {
            "id": self.id,
            "label": self.label,
            "brand": self.brand,
            "last4": self.last4,
        }


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", ctypes.wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_char)),
    ]


def _make_blob(data: bytes) -> tuple[_DATA_BLOB, ctypes.Array]:
    buf = ctypes.create_string_buffer(data, len(data))
    blob = _DATA_BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    return blob, buf


def _dpapi_available() -> bool:
    return sys.platform == "win32"


def _dpapi_protect(plaintext: bytes, entropy: bytes) -> bytes:
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    in_blob, _in_buf = _make_blob(plaintext)
    ent_blob, _ent_buf = _make_blob(entropy)
    out_blob = _DATA_BLOB()
    ok = crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        "Relay Local Payment Vault",
        ctypes.byref(ent_blob),
        None,
        None,
        0,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise ctypes.WinError()
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


def _dpapi_unprotect(ciphertext: bytes, entropy: bytes) -> bytes:
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    in_blob, _in_buf = _make_blob(ciphertext)
    ent_blob, _ent_buf = _make_blob(entropy)
    out_blob = _DATA_BLOB()
    ok = crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        ctypes.byref(ent_blob),
        None,
        None,
        0,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise ctypes.WinError()
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


def _encrypt(plaintext: bytes) -> bytes:
    if _dpapi_available():
        return b"DPAPI1" + _dpapi_protect(plaintext, ENTROPY)
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

    passphrase = os.getenv("RELAY_VAULT_PASSPHRASE", "")
    if len(passphrase) < 8:
        raise RuntimeError(
            "DPAPI unavailable; set RELAY_VAULT_PASSPHRASE (8+ chars) to encrypt vault."
        )
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = Scrypt(salt=salt, length=32, n=2**16, r=8, p=1).derive(passphrase.encode("utf-8"))
    ct = AESGCM(key).encrypt(nonce, plaintext, AAD)
    return b"AESG01" + salt + nonce + ct


def _decrypt(blob: bytes) -> bytes:
    header = blob[:6]
    if header == b"DPAPI1":
        if not _dpapi_available():
            raise RuntimeError("This vault requires Windows DPAPI to decrypt.")
        return _dpapi_unprotect(blob[6:], ENTROPY)
    if header == b"AESG01":
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

        passphrase = os.getenv("RELAY_VAULT_PASSPHRASE", "")
        if not passphrase:
            raise RuntimeError("Set RELAY_VAULT_PASSPHRASE to unlock this vault.")
        salt, nonce, ct = blob[6:22], blob[22:34], blob[34:]
        key = Scrypt(salt=salt, length=32, n=2**16, r=8, p=1).derive(passphrase.encode("utf-8"))
        return AESGCM(key).decrypt(nonce, ct, AAD)
    raise ValueError("Unrecognized vault format.")


def _default_settings() -> dict:
    return {
        "default_card_id": None,
        "auto_submit": True,
        "dry_run": False,
        "max_amount": 0.0,
        "allowed_origins": [],
        "allow_localhost": True,
        "allow_non_luhn_test_cards": True,
        "save_debug_screenshots": True,
        "max_history_events": 300,
        "confirm_wait_seconds": 12.0,
        "checkout_flow": "obscura_inject",  # obscura_inject | token_proxy | both
        "proxy_port": 8888,
        "token_preserve_bin": True,
    }


class VaultStore:
    def __init__(self, directory: Optional[Path] = None):
        env_dir = os.getenv("RELAY_VAULT_DIR")
        self.dir = Path(directory) if directory else (Path(env_dir) if env_dir else DEFAULT_DIR)
        self.vault_path = self.dir / "vault.bin"
        self.settings_path = self.dir / "settings.json"

    def _ensure_dir(self) -> None:
        self.dir.mkdir(mode=0o700, parents=True, exist_ok=True)

    def load_settings(self) -> dict:
        settings = _default_settings()
        if self.settings_path.is_file():
            try:
                loaded = json.loads(self.settings_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    settings.update(loaded)
            except Exception:
                pass
        return settings

    def save_settings(self, updates: dict) -> dict:
        self._ensure_dir()
        settings = self.load_settings()
        for k in (
            "default_card_id",
            "auto_submit",
            "dry_run",
            "max_amount",
            "allowed_origins",
            "allow_localhost",
            "allow_non_luhn_test_cards",
            "save_debug_screenshots",
            "max_history_events",
            "confirm_wait_seconds",
            "checkout_flow",
            "proxy_port",
            "token_preserve_bin",
        ):
            if k in updates:
                settings[k] = updates[k]
        if settings.get("checkout_flow") not in ("obscura_inject", "token_proxy", "both"):
            settings["checkout_flow"] = "obscura_inject"
        if settings.get("proxy_port") is not None:
            settings["proxy_port"] = max(0, min(int(settings["proxy_port"]), 65535))
        if settings["max_history_events"] is not None:
            settings["max_history_events"] = max(20, min(int(settings["max_history_events"]), 2000))
        if settings.get("confirm_wait_seconds") is not None:
            settings["confirm_wait_seconds"] = max(0.5, min(float(settings["confirm_wait_seconds"]), 120.0))
        if settings["max_amount"] is None:
            settings["max_amount"] = 0.0
        settings["max_amount"] = max(0.0, float(settings["max_amount"]))
        if isinstance(settings["allowed_origins"], str):
            settings["allowed_origins"] = [
                x.strip().rstrip("/")
                for x in settings["allowed_origins"].replace("\n", ",").split(",")
                if x.strip()
            ]
        elif isinstance(settings["allowed_origins"], list):
            settings["allowed_origins"] = [
                str(x).strip().rstrip("/") for x in settings["allowed_origins"] if str(x).strip()
            ]
        else:
            settings["allowed_origins"] = []
        tmp = self.settings_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(settings, indent=2), encoding="utf-8")
        tmp.replace(self.settings_path)
        return settings

    def _load_raw_cards(self) -> list[dict]:
        if not self.vault_path.is_file():
            return []
        raw = _decrypt(self.vault_path.read_bytes())
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, list):
            raise ValueError("Corrupted vault data.")
        return data

    def _save_raw_cards(self, cards: list[dict]) -> None:
        self._ensure_dir()
        payload = json.dumps(cards, separators=(",", ":")).encode("utf-8")
        encrypted = _encrypt(payload)
        tmp = self.vault_path.with_suffix(".tmp")
        with os.fdopen(
            os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb"
        ) as f:
            f.write(encrypted)
        tmp.replace(self.vault_path)

    def list_cards_public(self) -> list[dict]:
        """Return safe summaries for all stored cards (no PAN, CVV, or full expiry)."""
        cards = self._load_raw_cards()
        settings = self.load_settings()
        default_id = settings.get("default_card_id")
        if cards and not any(c.get("id") == default_id for c in cards):
            default_id = cards[0].get("id")
        out = []
        for c in cards:
            pan = c.get("pan", "")
            out.append({
                "id": c["id"],
                "label": c.get("label", "Card"),
                "cardholder": c.get("cardholder", ""),
                "brand": c.get("brand") or detect_brand(pan),
                "last4": pan[-4:],
                "expiry_masked": f"{c.get('expiry_month', '??')}/{str(c.get('expiry_year', '????'))[-2:]}",
                "is_default": c["id"] == default_id,
            })
        return out

    def get_card_for_local_edit(self, card_id: str) -> Optional[dict]:
        """Local admin portal ONLY — never call this from MCP tools."""
        cards = self._load_raw_cards()
        settings = self.load_settings()
        default_id = settings.get("default_card_id") or (cards[0]["id"] if cards else None)
        for c in cards:
            if c.get("id") == card_id:
                return {
                    "id": c["id"],
                    "label": c.get("label", "Card"),
                    "cardholder": c.get("cardholder", ""),
                    "pan": c["pan"],
                    "expiry": f"{c['expiry_month']}/{c['expiry_year'][-2:]}",
                    "expiry_month": c["expiry_month"],
                    "expiry_year": c["expiry_year"],
                    "cvv": c["cvv"],
                    "brand": c.get("brand") or detect_brand(c["pan"]),
                    "last4": c["pan"][-4:],
                    "is_default": c["id"] == default_id,
                }
        return None

    def add_card(
        self,
        pan: str,
        expiry: str,
        cvv: str,
        cardholder: str = "",
        label: str = "",
        set_default: bool = True,
        allow_non_luhn: bool = True,
    ) -> dict:
        digits = re.sub(r"\D", "", pan or "")
        if not (12 <= len(digits) <= 19):
            raise ValueError("Card number must contain 12 to 19 digits.")
        if not allow_non_luhn and not luhn_ok(digits):
            raise ValueError("Card number failed checksum (Luhn) validation.")
        exp_m, exp_y = parse_expiry(expiry or "")
        cvv_digits = re.sub(r"\D", "", cvv or "")
        if not (3 <= len(cvv_digits) <= 4):
            raise ValueError("CVV must be 3 or 4 digits.")
        brand = detect_brand(digits)
        card_id = uuid.uuid4().hex[:12]
        cards = self._load_raw_cards()
        record = {
            "id": card_id,
            "label": (label or f"{brand} {digits[-4:]}").strip()[:48],
            "cardholder": (cardholder or "").strip()[:80],
            "pan": digits,
            "expiry_month": exp_m,
            "expiry_year": exp_y,
            "cvv": cvv_digits,
            "brand": brand,
        }
        cards.append(record)
        self._save_raw_cards(cards)
        if set_default or len(cards) == 1:
            self.save_settings({"default_card_id": card_id})
        return {
            "id": card_id,
            "label": record["label"],
            "brand": brand,
            "last4": digits[-4:],
            "is_default": set_default or len(cards) == 1,
        }

    def update_card(
        self,
        card_id: str,
        label: Optional[str] = None,
        cardholder: Optional[str] = None,
        pan: Optional[str] = None,
        expiry: Optional[str] = None,
        cvv: Optional[str] = None,
        set_default: bool = False,
        allow_non_luhn: bool = True,
    ) -> dict:
        cards = self._load_raw_cards()
        target = next((c for c in cards if c.get("id") == card_id), None)
        if not target:
            raise ValueError("Card not found.")
        if label is not None:
            target["label"] = label.strip()[:48] or target.get("label", "Card")
        if cardholder is not None:
            target["cardholder"] = cardholder.strip()[:80]
        if pan is not None and pan.strip():
            digits = re.sub(r"\D", "", pan)
            if not (12 <= len(digits) <= 19):
                raise ValueError("Card number must contain 12 to 19 digits.")
            if not allow_non_luhn and not luhn_ok(digits):
                raise ValueError("Card number failed checksum (Luhn) validation.")
            target["pan"] = digits
            target["brand"] = detect_brand(digits)
        if expiry is not None and expiry.strip():
            exp_m, exp_y = parse_expiry(expiry)
            target["expiry_month"] = exp_m
            target["expiry_year"] = exp_y
        if cvv is not None and cvv.strip():
            cvv_digits = re.sub(r"\D", "", cvv)
            if not (3 <= len(cvv_digits) <= 4):
                raise ValueError("CVV must be 3 or 4 digits.")
            target["cvv"] = cvv_digits
        self._save_raw_cards(cards)
        if set_default:
            self.save_settings({"default_card_id": card_id})
        default_id = self.load_settings().get("default_card_id")
        return {
            "id": target["id"],
            "label": target["label"],
            "cardholder": target.get("cardholder", ""),
            "brand": target["brand"],
            "last4": target["pan"][-4:],
            "is_default": target["id"] == default_id,
        }

    def delete_card(self, card_id: str) -> None:
        cards = self._load_raw_cards()
        remaining = [c for c in cards if c.get("id") != card_id]
        if len(remaining) == len(cards):
            raise ValueError("Card not found.")
        self._save_raw_cards(remaining)
        settings = self.load_settings()
        if settings.get("default_card_id") == card_id:
            self.save_settings({"default_card_id": remaining[0]["id"] if remaining else None})

    def set_default_card(self, card_id: str) -> dict:
        cards = self._load_raw_cards()
        target = next((c for c in cards if c.get("id") == card_id), None)
        if not target:
            raise ValueError("Card not found.")
        self.save_settings({"default_card_id": card_id})
        return {
            "id": target["id"],
            "label": target.get("label", "Card"),
            "brand": target.get("brand") or detect_brand(target["pan"]),
            "last4": target["pan"][-4:],
            "is_default": True,
        }

    def save_default_card(
        self,
        pan: str,
        expiry: str,
        cvv: str,
        cardholder: str = "",
        label: str = "Default card",
        allow_non_luhn: bool = True,
    ) -> dict:
        """Convenience helper used by CLI / legacy callers."""
        return self.add_card(
            pan=pan,
            expiry=expiry,
            cvv=cvv,
            cardholder=cardholder,
            label=label,
            set_default=True,
            allow_non_luhn=allow_non_luhn,
        )

    def clear(self) -> None:
        if self.vault_path.exists():
            self.vault_path.unlink()
        self.save_settings({"default_card_id": None})

    def get_default_card(self) -> Optional[CardRecord]:
        cards = self._load_raw_cards()
        if not cards:
            return None
        settings = self.load_settings()
        target_id = settings.get("default_card_id")
        chosen = next((c for c in cards if c.get("id") == target_id), cards[0])
        return CardRecord(
            id=chosen["id"],
            label=chosen.get("label", "Default card"),
            cardholder=chosen.get("cardholder", ""),
            pan=chosen["pan"],
            expiry_month=chosen["expiry_month"],
            expiry_year=chosen["expiry_year"],
            cvv=chosen["cvv"],
            brand=chosen.get("brand") or detect_brand(chosen["pan"]),
        )

    def has_card(self) -> bool:
        return self.vault_path.is_file()

    def public_status(self) -> dict:
        settings = self.load_settings()
        card_summary = None
        vault_error = None
        if self.vault_path.is_file():
            try:
                card = self.get_default_card()
                if card:
                    card_summary = card.public_summary()
            except Exception as exc:
                vault_error = str(exc)
        return {
            "configured": card_summary is not None,
            "encryption": "windows_dpapi" if _dpapi_available() else "scrypt_aes_gcm",
            "card_count": len(self._safe_card_list()),
            "default_card": card_summary,
            "auto_submit": bool(settings.get("auto_submit", True)),
            "dry_run": bool(settings.get("dry_run", False)),
            "max_amount": float(settings.get("max_amount", 0.0)),
            "allowed_origins": list(settings.get("allowed_origins", [])),
            "allow_localhost": bool(settings.get("allow_localhost", True)),
            "save_debug_screenshots": bool(settings.get("save_debug_screenshots", True)),
            "checkout_flow": settings.get("checkout_flow", "obscura_inject"),
            "proxy_port": int(settings.get("proxy_port", 8888)),
            "token_preserve_bin": bool(settings.get("token_preserve_bin", True)),
            **({"vault_error": vault_error} if vault_error else {}),
        }

    def _safe_card_list(self) -> list[dict]:
        try:
            return self.list_cards_public()
        except Exception:
            return []


def _cli() -> None:
    """Minimal local CLI so users can enroll/manage their card from terminal."""
    import getpass

    store = VaultStore()
    if len(sys.argv) >= 2 and sys.argv[1] == "status":
        print(json.dumps(store.public_status(), indent=2))
        return
    if len(sys.argv) >= 2 and sys.argv[1] == "clear":
        store.clear()
        print("Vault cleared.")
        return
    print("Relay local card enrollment (input is encrypted locally with DPAPI).")
    label = input("Card label [Default card]: ").strip() or "Default card"
    holder = input("Cardholder name (optional): ").strip()
    pan = getpass.getpass("Card number (hidden): ").strip()
    expiry = input("Expiry (MM/YY or MM/YYYY): ").strip()
    cvv = getpass.getpass("CVV (hidden): ").strip()
    summary = store.save_default_card(pan, expiry, cvv, cardholder=holder, label=label)
    print("Saved:", json.dumps(summary))


if __name__ == "__main__":
    _cli()
