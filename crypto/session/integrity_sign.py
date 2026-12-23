"""Băm SHA-256 và ký số RSA-SHA256 để đảm bảo tính toàn vẹn & xác thực nguồn gốc.

Tham khảo `bmttnc-hutech-2380600715/Lab-04/hash/sha-256.py` và cấu trúc class
`bmttnc-hutech-2380600715/Lab-03/cipher/rsa/rsa_cipher.py`, đã nâng cấp:
- Dùng SHA-256 thay cho SHA-1 trong lab mẫu.
- Hỗ trợ đầy đủ UTF-8 và dữ liệu nhị phân `bytes` (không lỗi ascii).
- Sử dụng `Crypto.Signature.pkcs1_15` + `Crypto.PublicKey.RSA` (thống nhất pycryptodome).
"""

import hashlib
from pathlib import Path

from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15


def sha256_bytes(data: bytes) -> str:
    """Trả về chuỗi hex SHA-256 của dữ liệu bytes."""
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    """Trả về chuỗi hex SHA-256 của chuỗi UTF-8."""
    return sha256_bytes(text.encode("utf-8"))


def sha256_file(file_path: str, chunk_size: int = 65536) -> str:
    """Tính SHA-256 của tệp tin theo từng chunk để tiết kiệm bộ nhớ."""
    digest = hashlib.sha256()
    with Path(file_path).open("rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


class SignatureService:
    """Dịch vụ sinh khóa, ký số và xác minh chữ ký RSA-SHA256."""

    @staticmethod
    def generate_key_pair(bits: int = 2048) -> tuple[bytes, bytes]:
        """Sinh cặp khóa RSA (private_pem, public_pem)."""
        key = RSA.generate(bits)
        private_pem = key.export_key(format="PEM")
        public_pem = key.publickey().export_key(format="PEM")
        return private_pem, public_pem

    @staticmethod
    def sign_bytes(data: bytes, private_key_pem: bytes) -> bytes:
        """Ký số SHA-256 trên dữ liệu bytes bằng khóa riêng RSA (PEM)."""
        private_key = RSA.import_key(private_key_pem)
        digest = SHA256.new(data)
        return pkcs1_15.new(private_key).sign(digest)

    @staticmethod
    def verify_bytes(data: bytes, signature: bytes, public_key_pem: bytes) -> bool:
        """Xác minh chữ ký RSA-SHA256 bằng khóa công khai RSA (PEM)."""
        try:
            public_key = RSA.import_key(public_key_pem)
            digest = SHA256.new(data)
            pkcs1_15.new(public_key).verify(digest, signature)
            return True
        except (ValueError, TypeError):
            return False
