"""Single-owner, test-only encrypted card record."""
import os
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

CARDS = {"4242424242424242", "5555555555554444"}
AAD = b"relay/test/v1"


class Vault:
    def __init__(self, path=None, bucket=None, client=None):
        self.path = path or Path.home() / ".relay-test" / "card.bin"
        self.bucket = bucket
        if bucket and client is None:
            import boto3
            client = boto3.client("s3")
        self.client = client

    def object(self):
        return dict(Bucket=self.bucket, Key="relay-demo/v1/card.bin")

    @staticmethod
    def cipher(password, salt):
        if len(password) < 12:
            raise ValueError()
        key = Scrypt(salt=salt, length=32, n=2**16, r=8, p=1).derive(password.encode())
        return AESGCM(key)

    def save(self, pan, expiry, password):
        if pan not in CARDS or expiry != "12/34":
            raise ValueError()
        salt, nonce = os.urandom(16), os.urandom(12)
        data = salt + nonce + self.cipher(password, salt).encrypt(
            nonce, (pan + expiry).encode(), AAD)
        if self.bucket:
            self.client.put_object(**self.object(), Body=data, IfNoneMatch="*")
        else:
            self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with os.fdopen(os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
                f.write(data)

    def unlock(self, password):
        if self.bucket:
            data = self.client.get_object(**self.object())["Body"].read(256)
        else:
            data = self.path.read_bytes()
        raw = self.cipher(password, data[:16]).decrypt(data[16:28], data[28:], AAD).decode()
        if raw[:16] not in CARDS or raw[16:] != "12/34":
            raise ValueError()
        return raw[:16], raw[16:]
