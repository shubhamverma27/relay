"""One-time synthetic token card store and local detokenization proxy (Flow B).

Allows an AI agent to keep using its OWN browser (Chrome / Playwright / Puppeteer)
while never seeing the user's real card credentials:
  1. Agent calls `issue_one_time_card(merchant_origin)`.
  2. Relay mints a single-use, Luhn-valid synthetic token card bound strictly
     to `merchant_origin` with a short TTL and optional spend cap.
  3. Agent enters the synthetic card in its own browser routed through Relay's
     local HTTP/HTTPS proxy (http://127.0.0.1:<port>).
  4. When the outbound checkout request targets the bound origin and contains
     the token PAN, the proxy swaps token PAN/expiry/CVV with the real card
     from VaultStore in-flight, burns the token immediately, and scrubs any
     echoed real card data from the HTTP response.

NOTE: Plain HTTP (localhost/testing) works out of the box. For HTTPS merchants,
the agent browser must trust Relay's local Root CA (prefer passing the SPKI
fingerprint flag to a dedicated browser session instead of installing system-wide).
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import http.client
import json
import os
import re
import secrets
import select
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Optional

from redact import scrub_text
from vault_store import CardRecord, VaultStore, luhn_ok


def _luhn_check_digit(partial: str) -> str:
    digits = [int(c) for c in partial]
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 0:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return str((10 - (total % 10)) % 10)


def generate_token_pan(exclude_pan: str = "", bin_prefix: str = "", target_len: int = 16) -> str:
    """Generate a Luhn-valid synthetic PAN.

    When `bin_prefix` is supplied (typically the public 6-digit IIN/BIN of the
    vault card), the synthetic token preserves that issuer/country/network prefix
    so merchants with client-side BIN/country checks (e.g. RuPay, domestic Visa/MC,
    Amex 15-digit) accept the token while keeping the remaining digits random.
    """
    prefix = re.sub(r"\D", "", bin_prefix or "")[:8] or "4111"
    length = max(12, min(int(target_len or 16), 19))
    rand_len = max(1, length - len(prefix) - 1)
    while True:
        body = prefix + "".join(str(secrets.randbelow(10)) for _ in range(rand_len))
        pan = body + _luhn_check_digit(body)
        if pan != exclude_pan and luhn_ok(pan):
            return pan


def generate_token_expiry() -> tuple[str, str]:
    now = datetime.datetime.now(datetime.timezone.utc)
    month = secrets.randbelow(12) + 1
    year = now.year + 2 + secrets.randbelow(3)
    return f"{month:02d}", str(year)


def generate_token_cvv(length: int = 3) -> str:
    return "".join(str(secrets.randbelow(10)) for _ in range(max(3, min(length, 4))))


_MULTI_LABEL_TLDS = frozenset({
    "co.in", "net.in", "org.in", "gov.in", "ac.in", "gen.in", "firm.in",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.nz", "co.jp", "ne.jp", "or.jp", "com.sg", "com.br", "com.mx",
    "co.za", "com.hk", "com.tw", "com.tr", "co.kr",
})


def _registrable_domain(host: str) -> str:
    h = (host or "").strip(".").lower()
    if not h or h == "localhost":
        return h
    # IPv4 / IPv6 literals must match strictly.
    if re.fullmatch(r"[\d.]+", h) or ":" in h:
        return h
    parts = h.split(".")
    if len(parts) <= 2:
        return h
    last2 = ".".join(parts[-2:])
    if last2 in _MULTI_LABEL_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last2


def _origin_matches(bound_origin: str, attempt_origin: str) -> bool:
    """Allow exact origin OR same-site sibling subdomain (e.g. www.shop.com -> payments.shop.com).

    Strictly blocks cross-site hosts (e.g. evil.com or shop.com.evil.com) and scheme downgrades.
    Localhost / IP literals require exact scheme + host + port.
    """
    b = urllib.parse.urlsplit(bound_origin.rstrip("/").lower())
    a = urllib.parse.urlsplit(attempt_origin.rstrip("/").lower())
    if not b.scheme or not a.scheme or b.scheme != a.scheme:
        return False
    if b.netloc == a.netloc:
        return True
    b_host, a_host = (b.hostname or "").lower(), (a.hostname or "").lower()
    if not b_host or not a_host:
        return False
    # Never broaden localhost or IP-literal origins across ports/hosts.
    if b_host == "localhost" or re.fullmatch(r"[\d.]+", b_host) or ":" in b_host:
        return False
    if (b.port or None) != (a.port or None):
        return False
    return _registrable_domain(b_host) == _registrable_domain(a_host)


def _norm_origin(url_or_origin: str) -> str:
    p = urllib.parse.urlsplit((url_or_origin or "").strip())
    if not p.scheme or not p.hostname:
        raise ValueError("Provide a full origin like https://merchant.example or http://127.0.0.1:8080")
    if p.scheme not in ("http", "https"):
        raise ValueError("Only http and https origins are supported.")
    return f"{p.scheme.lower()}://{p.netloc.lower()}"


class TokenStore:
    """Stores ONLY synthetic one-time token cards + vault card IDs (never raw real PAN/CVV)."""

    def __init__(self, vault: Optional[VaultStore] = None):
        self.vault = vault or VaultStore()
        self.path = self.vault.dir / "tokens.json"
        self._lock = threading.Lock()

    def _load(self) -> list[dict]:
        if not self.path.is_file():
            return []
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return data if isinstance(data, list) else []
        except Exception:
            return []

    def _save(self, items: list[dict]) -> None:
        self.vault._ensure_dir()
        tmp = self.path.with_suffix(".tmp")
        with os.fdopen(
            os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8"
        ) as f:
            json.dump(items[-100:], f, indent=2)
        tmp.replace(self.path)

    def _prune_statuses(self, items: list[dict]) -> bool:
        now = time.time()
        changed = False
        for t in items:
            if t.get("status") == "active" and now >= float(t.get("expires_at", 0)):
                t["status"] = "expired"
                changed = True
        return changed

    def mint(
        self,
        merchant_origin: str,
        ttl_seconds: int = 300,
        max_amount: Optional[float] = None,
        card_id: Optional[str] = None,
    ) -> dict:
        settings = self.vault.load_settings()
        origin = _norm_origin(merchant_origin)
        p = urllib.parse.urlsplit(origin)
        if p.scheme == "http" and p.hostname not in ("127.0.0.1", "localhost"):
            raise ValueError("Plain HTTP is only allowed for localhost/127.0.0.1.")
        if p.scheme == "http" and not settings.get("allow_localhost", True):
            raise ValueError("Localhost testing is disabled in Guardrails.")

        allowed = settings.get("allowed_origins") or []
        if allowed and not any(origin == a.rstrip("/").lower() for a in allowed):
            raise ValueError(f"Origin {origin} is not in your Guardrails allowed_origins list.")

        real_card = self.vault.get_default_card()
        if not real_card:
            raise ValueError("No default card saved in Relay Payment Vault.")
        if card_id and card_id != real_card.id:
            # Allow binding to a specific card when multiple cards exist.
            cards = self.vault._load_raw_cards()
            if not any(c.get("id") == card_id for c in cards):
                raise ValueError("Requested card_id not found.")
        else:
            card_id = real_card.id

        guard_cap = float(settings.get("max_amount", 0.0) or 0.0)
        eff_cap = max_amount if (max_amount is not None and max_amount > 0) else (guard_cap if guard_cap > 0 else None)
        if guard_cap > 0 and eff_cap is not None and eff_cap > guard_cap:
            eff_cap = guard_cap

        ttl = max(30, min(int(ttl_seconds), 1800))
        preserve_bin = bool(settings.get("token_preserve_bin", True))
        bin_prefix = real_card.pan[:6] if preserve_bin else ""
        tok_pan = generate_token_pan(
            exclude_pan=real_card.pan,
            bin_prefix=bin_prefix,
            target_len=len(real_card.pan) if preserve_bin else 16,
        )
        exp_m, exp_y = generate_token_expiry()
        cvv_len = 4 if real_card.brand == "Amex" else 3
        tok_cvv = generate_token_cvv(cvv_len)
        now = time.time()

        record = {
            "token_id": "tok_" + uuid.uuid4().hex[:12],
            "card_id": card_id,
            "bound_origin": origin,
            "token_pan": tok_pan,
            "token_exp_m": exp_m,
            "token_exp_y": exp_y,
            "token_cvv": tok_cvv,
            "cardholder": real_card.cardholder or "Cardholder",
            "max_amount": eff_cap,
            "created_at": now,
            "expires_at": now + ttl,
            "used_at": None,
            "status": "active",
            "real_brand": real_card.brand,
            "real_last4": real_card.last4,
        }
        with self._lock:
            items = self._load()
            self._prune_statuses(items)
            items.append(record)
            self._save(items)

        return {
            "token_id": record["token_id"],
            "card_number": tok_pan,
            "expiry": f"{exp_m}/{exp_y[-2:]}",
            "expiry_month": exp_m,
            "expiry_year": exp_y,
            "cvv": tok_cvv,
            "cardholder": record["cardholder"],
            "bound_origin": origin,
            "max_amount": eff_cap,
            "expires_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(record["expires_at"])),
            "single_use": True,
            "real_card_summary": {"brand": real_card.brand, "last4": real_card.last4},
        }

    def list_public(self) -> list[dict]:
        with self._lock:
            items = self._load()
            if self._prune_statuses(items):
                self._save(items)
        out = []
        for t in reversed(items[-30:]):
            out.append({
                "token_id": t["token_id"],
                "bound_origin": t["bound_origin"],
                "token_last4": t["token_pan"][-4:],
                "real_brand": t.get("real_brand", "Card"),
                "real_last4": t.get("real_last4", "????"),
                "max_amount": t.get("max_amount"),
                "status": t["status"],
                "expires_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(float(t["expires_at"]))),
                "used_at": (
                    time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(float(t["used_at"])))
                    if t.get("used_at")
                    else None
                ),
            })
        return out

    def revoke(self, token_id: str) -> bool:
        with self._lock:
            items = self._load()
            for t in items:
                if t["token_id"] == token_id and t["status"] == "active":
                    t["status"] = "revoked"
                    self._save(items)
                    return True
        return False

    def has_active_origin(self, origin: str) -> bool:
        norm = origin.rstrip("/").lower()
        with self._lock:
            items = self._load()
            self._prune_statuses(items)
            return any(t["status"] == "active" and _origin_matches(t["bound_origin"], norm) for t in items)

    def _load_real_card(self, card_id: str) -> Optional[CardRecord]:
        cards = self.vault._load_raw_cards()
        match = next((c for c in cards if c.get("id") == card_id), None)
        if not match:
            return self.vault.get_default_card()
        return CardRecord(
            id=match["id"],
            label=match.get("label", "Card"),
            cardholder=match.get("cardholder", ""),
            pan=match["pan"],
            expiry_month=match["expiry_month"],
            expiry_year=match["expiry_year"],
            cvv=match["cvv"],
            brand=match.get("brand", "Card"),
        )

    def detokenize_body(self, origin: str, body: bytes) -> tuple[bytes, Optional[dict], Optional[CardRecord]]:
        """Replace an active single-use token PAN/expiry/CVV with the real vault card in-flight.

        Strictly enforces origin match, TTL expiry, and single-use burn.
        Returns (updated_body, event_meta_or_None, real_card_for_response_scrub_or_None).
        """
        if not body:
            return body, None, None
        try:
            text = body.decode("utf-8")
        except UnicodeDecodeError:
            return body, None, None

        norm = origin.rstrip("/").lower()
        with self._lock:
            items = self._load()
            changed = self._prune_statuses(items)
            for t in items:
                if t["status"] != "active":
                    continue
                tok_pan = t["token_pan"]
                pan_re = re.compile(r"[\s\-]*".join(re.escape(d) for d in tok_pan))
                if not pan_re.search(text):
                    continue

                # Token PAN appeared! Enforce same-site origin binding (blocks cross-site phishing).
                if not _origin_matches(t["bound_origin"], norm):
                    t["status"] = "blocked_origin"
                    self._save(items)
                    return (
                        body,
                        {
                            "token_id": t["token_id"],
                            "status": "blocked_origin",
                            "bound_origin": t["bound_origin"],
                            "attempted_origin": norm,
                        },
                        None,
                    )

                # Pre-submit BIN/card-verify calls often send only the card number without CVV.
                # Leave them unswapped (same BIN + Luhn already passes!) and DO NOT burn the token
                # until the real payment POST carrying the token CVV arrives.
                tok_cvv = re.escape(t["token_cvv"])
                cvv_re = re.compile(
                    rf'((?:cvv2?|cvc2?|csc|security[_-]?code)["\']?\s*[:=]\s*["\']?){tok_cvv}(?=["\',&\s}}]|$)',
                    flags=re.IGNORECASE,
                )
                if not cvv_re.search(text):
                    return body, None, None

                real = self._load_real_card(t["card_id"])
                if not real:
                    return body, None, None

                # Replace token PAN (preserving optional formatting removal).
                new_text = pan_re.sub(real.pan, text)

                # Replace token expiry variants.
                mm = re.escape(t["token_exp_m"])
                yy = re.escape(t["token_exp_y"][-2:])
                yyyy = re.escape(t["token_exp_y"])
                new_text = re.sub(rf"{mm}\s*[/\-]\s*{yyyy}", f"{real.expiry_month}/{real.expiry_year}", new_text)
                new_text = re.sub(rf"{mm}%2[Ff]{yyyy}", f"{real.expiry_month}%2F{real.expiry_year}", new_text)
                new_text = re.sub(rf"{mm}\s*[/\-]\s*{yy}", f"{real.expiry_month}/{real.expiry_year[-2:]}", new_text)
                new_text = re.sub(rf"{mm}%2[Ff]{yy}", f"{real.expiry_month}%2F{real.expiry_year[-2:]}", new_text)
                new_text = re.sub(rf"(?<!\d){mm}{yy}(?!\d)", f"{real.expiry_month}{real.expiry_year[-2:]}", new_text)

                # Replace split month/year form/JSON fields when paired with token PAN.
                new_text = re.sub(
                    rf'((?:exp(?:iry)?[_-]?month|cc-exp-month)["\']?\s*[:=]\s*["\']?){mm}(?=["\',&\s}}]|$)',
                    rf"\g<1>{real.expiry_month}",
                    new_text,
                    flags=re.IGNORECASE,
                )
                new_text = re.sub(
                    rf'((?:exp(?:iry)?[_-]?year|cc-exp-year)["\']?\s*[:=]\s*["\']?)(?:{yyyy}|{yy})(?=["\',&\s}}]|$)',
                    rf"\g<1>{real.expiry_year}",
                    new_text,
                    flags=re.IGNORECASE,
                )

                # Replace token CVV in CVV/CSC labeled positions.
                new_text = cvv_re.sub(rf"\g<1>{real.cvv}", new_text)

                # Burn token immediately (single-use!).
                t["status"] = "used"
                t["used_at"] = time.time()
                self._save(items)

                return (
                    new_text.encode("utf-8"),
                    {
                        "token_id": t["token_id"],
                        "status": "detokenized",
                        "origin": norm,
                        "real_brand": real.brand,
                        "real_last4": real.last4,
                    },
                    real,
                )

            if changed:
                self._save(items)
        return body, None, None


# ---------------- Local Root CA for Optional HTTPS Interception ----------------
def ensure_local_ca(vault_dir: Path) -> dict:
    """Create or load Relay's local Root CA for optional HTTPS proxy detokenization."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    cert_path = vault_dir / "proxy_ca.pem"
    key_path = vault_dir / "proxy_ca_key.pem"
    leaf_key_path = vault_dir / "proxy_leaf_key.pem"
    if not (cert_path.is_file() and key_path.is_file()):
        vault_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = issuer = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, "Relay Local Detokenization CA"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Relay Localhost Only"),
        ])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256())
        )
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        with os.fdopen(
            os.open(str(key_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb"
        ) as f:
            f.write(
                key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.TraditionalOpenSSL,
                    serialization.NoEncryption(),
                )
            )
    else:
        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())

    # Dedicated shared leaf key so Chrome's --ignore-certificate-errors-spki-list matches every leaf cert.
    if not leaf_key_path.is_file():
        leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        with os.fdopen(
            os.open(str(leaf_key_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb"
        ) as f:
            f.write(
                leaf_key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.TraditionalOpenSSL,
                    serialization.NoEncryption(),
                )
            )
    else:
        leaf_key = serialization.load_pem_private_key(leaf_key_path.read_bytes(), password=None)

    spki_der = leaf_key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    spki_b64 = base64.b64encode(hashlib.sha256(spki_der).digest()).decode("ascii")
    return {
        "cert_path": str(cert_path),
        "key_path": str(key_path),
        "leaf_key_path": str(leaf_key_path),
        "spki_sha256_b64": spki_b64,
    }


def _mint_leaf_ssl_context(vault_dir: Path, hostname: str) -> ssl.SSLContext:
    import ipaddress
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import NameOID

    ca_info = ensure_local_ca(vault_dir)
    ca_cert = x509.load_pem_x509_certificate(Path(ca_info["cert_path"]).read_bytes())
    ca_key = serialization.load_pem_private_key(Path(ca_info["key_path"]).read_bytes(), password=None)
    leaf_key = serialization.load_pem_private_key(Path(ca_info["leaf_key_path"]).read_bytes(), password=None)
    now = datetime.datetime.now(datetime.timezone.utc)
    try:
        san = x509.IPAddress(ipaddress.ip_address(hostname))
    except ValueError:
        san = x509.DNSName(hostname)
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)]))
        .issuer_name(ca_cert.subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([san]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    with tempfile.NamedTemporaryFile(delete=False, suffix=".pem") as cf, tempfile.NamedTemporaryFile(
        delete=False, suffix=".pem"
    ) as kf:
        cf.write(leaf_cert.public_bytes(serialization.Encoding.PEM))
        kf.write(
            leaf_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            )
        )
        c_name, k_name = cf.name, kf.name
    try:
        ctx.load_cert_chain(certfile=c_name, keyfile=k_name)
        ctx.set_alpn_protocols(["http/1.1"])
    finally:
        for fn in (c_name, k_name):
            try:
                os.unlink(fn)
            except OSError:
                pass
    return ctx


class DetokenizingProxy:
    """Localhost HTTP/HTTPS proxy swapping active one-time token cards for real vault cards."""

    def __init__(self, token_store: TokenStore, port: int = 0, on_event=None):
        self.tokens = token_store
        self.on_event = on_event
        self.requested_port = port
        self.server: Optional[ThreadingHTTPServer] = None
        self.port = 0

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}" if self.port else ""

    def _emit(self, event: dict) -> None:
        if self.on_event:
            try:
                self.on_event(event)
            except Exception:
                pass

    def _forward_and_scrub(
        self,
        scheme: str,
        host: str,
        port: int,
        method: str,
        path: str,
        headers: dict[str, str],
        body: bytes,
    ) -> tuple[int, str, list[tuple[str, str]], bytes]:
        origin = f"{scheme}://{host}" + (
            "" if (scheme == "http" and port == 80) or (scheme == "https" and port == 443) else f":{port}"
        )
        new_body, meta, real_card = self.tokens.detokenize_body(origin, body)
        if meta:
            self._emit(meta)
            if meta.get("status") == "blocked_origin":
                return (
                    403,
                    "Forbidden",
                    [("Content-Type", "application/json")],
                    json.dumps({"error": "token_origin_mismatch"}).encode("utf-8"),
                )

        fwd_headers = {
            k: v
            for k, v in headers.items()
            if k.lower() not in ("proxy-connection", "connection", "transfer-encoding", "accept-encoding")
        }
        if new_body:
            fwd_headers["Content-Length"] = str(len(new_body))
        fwd_headers["Connection"] = "close"

        conn_cls = http.client.HTTPSConnection if scheme == "https" else http.client.HTTPConnection
        conn = conn_cls(host, port, timeout=25)
        try:
            conn.request(method, path, body=new_body if new_body else None, headers=fwd_headers)
            resp = conn.getresponse()
            resp_body = resp.read()
            resp_headers = [
                (k, v)
                for k, v in resp.getheaders()
                if k.lower() not in ("transfer-encoding", "connection", "content-length")
            ]
            # Scrub any echoed real card digits from response body before returning to browser/agent!
            if real_card is not None and resp_body:
                try:
                    scrubbed = scrub_text(resp_body.decode("utf-8"), real_card).encode("utf-8")
                    resp_body = scrubbed
                except UnicodeDecodeError:
                    pass
            return resp.status, resp.reason, resp_headers, resp_body
        finally:
            conn.close()

    def start(self) -> str:
        proxy_ref = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def _handle_http(self):
                parsed = urllib.parse.urlsplit(self.path)
                if not parsed.hostname:
                    self.send_error(400, "Bad proxy request")
                    return
                scheme = parsed.scheme or "http"
                port = parsed.port or (443 if scheme == "https" else 80)
                path = urllib.parse.urlunsplit(("", "", parsed.path or "/", parsed.query, ""))
                n = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(n) if n > 0 else b""
                headers = {k: v for k, v in self.headers.items()}
                status, reason, resp_headers, resp_body = proxy_ref._forward_and_scrub(
                    scheme, parsed.hostname, port, self.command, path, headers, body
                )
                self.send_response(status, reason)
                for k, v in resp_headers:
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(resp_body)))
                self.send_header("Connection", "close")
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(resp_body)

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _handle_http

            def do_CONNECT(self):
                # CRITICAL: always close the outer HTTP handler after CONNECT finishes so
                # BaseHTTPRequestHandler never parses trailing TLS bytes as an HTTP request.
                self.close_connection = True
                host, _, port_s = self.path.partition(":")
                port = int(port_s or "443")
                origin = f"https://{host.lower()}" + ("" if port == 443 else f":{port}")

                # Intercept TLS ONLY when an active token is bound to this exact origin AND CA exists.
                if proxy_ref.tokens.has_active_origin(origin) and (proxy_ref.tokens.vault.dir / "proxy_ca.pem").is_file():
                    self.send_response(200, "Connection Established")
                    self.end_headers()
                    ctx = _mint_leaf_ssl_context(proxy_ref.tokens.vault.dir, host)
                    client_tls = ctx.wrap_socket(self.connection, server_side=True)
                    try:
                        raw_req = b""
                        while b"\r\n\r\n" not in raw_req and len(raw_req) < 65536:
                            chunk = client_tls.recv(4096)
                            if not chunk:
                                return
                            raw_req += chunk
                        head_bytes, rest = raw_req.split(b"\r\n\r\n", 1)
                        head_lines = head_bytes.decode("latin-1").split("\r\n")
                        method, target, _ = head_lines[0].split(" ", 2)
                        hdrs = {}
                        for line in head_lines[1:]:
                            if ":" in line:
                                k, v = line.split(":", 1)
                                hdrs[k.strip()] = v.strip()
                        cl = int(hdrs.get("Content-Length", "0"))
                        body = rest
                        while len(body) < cl:
                            chunk = client_tls.recv(4096)
                            if not chunk:
                                break
                            body += chunk
                        status, reason, resp_headers, resp_body = proxy_ref._forward_and_scrub(
                            "https", host, port, method, target, hdrs, body[:cl] if cl else body
                        )
                        out = f"HTTP/1.1 {status} {reason}\r\n".encode("latin-1")
                        for k, v in resp_headers:
                            out += f"{k}: {v}\r\n".encode("latin-1")
                        out += f"Content-Length: {len(resp_body)}\r\nConnection: close\r\n\r\n".encode("latin-1")
                        out += resp_body
                        client_tls.sendall(out)
                    except OSError:
                        return
                    finally:
                        try:
                            client_tls.close()
                        except OSError:
                            pass
                    return

                # Passthrough TCP tunnel for all other domains (zero interception).
                try:
                    upstream = socket.create_connection((host, port), timeout=15)
                except OSError:
                    self.send_error(502, "Upstream unreachable")
                    return
                self.send_response(200, "Connection Established")
                self.end_headers()
                socks = [self.connection, upstream]
                try:
                    while True:
                        r, _, _ = select.select(socks, [], [], 120)
                        if not r:
                            break
                        for s in r:
                            try:
                                data = s.recv(16384)
                            except OSError:
                                return
                            if not data:
                                return
                            target_sock = upstream if s is self.connection else self.connection
                            try:
                                target_sock.sendall(data)
                            except OSError:
                                return
                finally:
                    try:
                        upstream.close()
                    except OSError:
                        pass

        class _ProxyServer(ThreadingHTTPServer):
            daemon_threads = True
            allow_reuse_address = True
            request_queue_size = 64

        try:
            self.server = _ProxyServer(("127.0.0.1", self.requested_port), Handler)
        except OSError:
            self.server = _ProxyServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_port
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self.url

    def stop(self) -> None:
        if self.server:
            try:
                self.server.shutdown()
                self.server.server_close()
            except Exception:
                pass
            self.server = None
            self.port = 0


def find_chromium_browser() -> Optional[str]:
    """Auto-detect Chrome, Edge, Brave, or Chromium on Windows, macOS, or Linux."""
    env_bin = os.getenv("RELAY_CHROME_BIN")
    if env_bin and Path(env_bin).is_file():
        return env_bin

    candidates: list[str] = []
    if sys.platform == "win32":
        for root in (
            os.getenv("PROGRAMFILES", r"C:\Program Files"),
            os.getenv("PROGRAMFILES(X86)", r"C:\Program Files (x86)"),
            os.getenv("LOCALAPPDATA", ""),
        ):
            if not root:
                continue
            candidates.extend([
                str(Path(root) / "Google" / "Chrome" / "Application" / "chrome.exe"),
                str(Path(root) / "Microsoft" / "Edge" / "Application" / "msedge.exe"),
                str(Path(root) / "BraveSoftware" / "Brave-Browser" / "Application" / "brave.exe"),
                str(Path(root) / "Chromium" / "Application" / "chrome.exe"),
            ])
    elif sys.platform == "darwin":
        candidates.extend([
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Chromium.app/Contents/MacOS/Chromium",
            "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        ])
    else:
        for name in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "brave-browser", "microsoft-edge"):
            found = shutil.which(name)
            if found:
                candidates.append(found)

    for path in candidates:
        if path and Path(path).is_file():
            return path
    return None


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def build_proxied_browser_args(
    browser_bin: str,
    user_data_dir: str,
    proxy_url: str,
    spki_b64: str,
    url: str,
    cdp_port: Optional[int] = None,
) -> list[str]:
    args = [
        browser_bin,
        f"--user-data-dir={user_data_dir}",
        f"--proxy-server={proxy_url}",
        "--proxy-bypass-list=<-loopback>",
        f"--ignore-certificate-errors-spki-list={spki_b64}",
        "--no-first-run",
        "--no-default-browser-check",
        "--window-size=1280,900",
    ]
    if cdp_port:
        args.append(f"--remote-debugging-port={int(cdp_port)}")
        args.append("--remote-debugging-address=127.0.0.1")
    if url:
        args.append(url)
    return args


class ProxiedBrowserSession:
    """Manages an ephemeral, isolated Chrome/Chromium window routed strictly through Relay's proxy."""

    def __init__(self, vault_dir: Path):
        self.vault_dir = vault_dir
        self.proc: Optional[subprocess.Popen] = None
        self.profile_dir: Optional[str] = None
        self.browser_bin: Optional[str] = None
        self.cdp_port: Optional[int] = None
        self.cdp = None
        self.last_url: str = ""
        self._lock = threading.Lock()

    def is_running(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def get_cdp(self):
        from cdp_client import ChromeCDP

        with self._lock:
            if not self.is_running() or not self.cdp_port:
                raise RuntimeError("No proxied Chrome session running. Call launch_proxied_browser(url) first.")
            if self.cdp is None:
                self.cdp = ChromeCDP(self.cdp_port)
            return self.cdp

    def launch(self, url: str, proxy_url: str) -> dict:
        from cdp_client import ChromeCDP

        clean_url = (url or "about:blank").strip()
        if clean_url != "about:blank":
            p = urllib.parse.urlsplit(clean_url)
            if p.scheme not in ("http", "https") or not p.hostname:
                raise ValueError("URL must start with https:// or http://localhost.")
        browser_bin = find_chromium_browser()
        if not browser_bin:
            raise RuntimeError(
                "No Chrome/Edge/Brave/Chromium browser found. Set RELAY_CHROME_BIN to your browser executable."
            )
        ca = ensure_local_ca(self.vault_dir)
        with self._lock:
            self._close_unlocked()
            profile_dir = tempfile.mkdtemp(prefix="relay-browser-")
            cdp_port = _find_free_port()
            args = build_proxied_browser_args(
                browser_bin, profile_dir, proxy_url, ca["spki_sha256_b64"], clean_url, cdp_port=cdp_port
            )
            creationflags = subprocess.DETACHED_PROCESS if sys.platform == "win32" else 0
            self.proc = subprocess.Popen(
                args,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=creationflags,
            )
            self.profile_dir = profile_dir
            self.browser_bin = browser_bin
            self.cdp_port = cdp_port
            self.cdp = ChromeCDP(cdp_port)
            self.last_url = clean_url
            return {
                "launched": True,
                "pid": self.proc.pid,
                "cdp_port": cdp_port,
                "browser": Path(browser_bin).name,
                "url": clean_url,
                "proxy_url": proxy_url,
                "spki_sha256_b64": ca["spki_sha256_b64"],
                "isolated_profile": True,
                "automation_ready": True,
                "next_step": "Use chrome_snapshot, chrome_click, chrome_fill, chrome_screenshot, and issue_one_time_card to operate this browser.",
            }

    def status(self) -> dict:
        with self._lock:
            running = self.is_running()
            if not running and self.profile_dir:
                self._cleanup_profile_unlocked()
            return {
                "running": running,
                "pid": self.proc.pid if running else None,
                "cdp_port": self.cdp_port if running else None,
                "browser": Path(self.browser_bin).name if (running and self.browser_bin) else None,
                "url": self.last_url if running else "",
            }

    def _cleanup_profile_unlocked(self) -> None:
        if self.profile_dir:
            try:
                shutil.rmtree(self.profile_dir, ignore_errors=True)
            except Exception:
                pass
            self.profile_dir = None

    def _close_unlocked(self) -> bool:
        if self.cdp is not None:
            try:
                self.cdp.close()
            except Exception:
                pass
            self.cdp = None
        was_running = self.is_running()
        if was_running and self.proc is not None:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=3)
            except Exception:
                try:
                    self.proc.kill()
                except Exception:
                    pass
        self.proc = None
        self.cdp_port = None
        self.last_url = ""
        self._cleanup_profile_unlocked()
        return was_running

    def close(self) -> dict:
        with self._lock:
            closed = self._close_unlocked()
        return {"closed": closed, "running": False}
