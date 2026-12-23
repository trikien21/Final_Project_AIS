"""RSA tự cài đặt: sinh khóa, mã hóa/giải mã (OAEP), ký/xác minh (PSS), theo RFC 8017.

Không dùng thư viện mật mã; chỉ dùng `hashlib` (SHA-256) và `secrets` (số ngẫu nhiên).
"""

import hashlib
import hmac
import secrets
from dataclasses import dataclass, field

from .number_theory import generate_prime, mod_inverse
from .rsa_keys import PRIVATE_LABEL, PUBLIC_LABEL, decode_pem, encode_pem

RSA_KEY_SIZES = (2048, 3072, 4096)
PUBLIC_EXPONENT = 65537
HASH_LEN = hashlib.sha256().digest_size
SALT_LEN = HASH_LEN


@dataclass(frozen=True)
class RsaPublicKey:
    n: int
    e: int

    @property
    def size_bytes(self) -> int:
        return (self.n.bit_length() + 7) // 8

    def to_pem(self) -> str:
        return encode_pem([self.n, self.e], PUBLIC_LABEL)

    @classmethod
    def from_pem(cls, pem: str) -> "RsaPublicKey":
        n, e = decode_pem(pem, PUBLIC_LABEL, 2)
        return cls(n, e)


@dataclass(frozen=True)
class RsaPrivateKey:
    n: int
    e: int
    d: int = field(repr=False)
    p: int = field(repr=False)
    q: int = field(repr=False)

    @property
    def size_bytes(self) -> int:
        return (self.n.bit_length() + 7) // 8

    def public_key(self) -> RsaPublicKey:
        return RsaPublicKey(self.n, self.e)

    def power(self, c: int) -> int:
        """Tính c^d mod n, tăng tốc bằng định lý số dư Trung Hoa (CRT)."""
        dp, dq = self.d % (self.p - 1), self.d % (self.q - 1)
        q_inv = mod_inverse(self.q, self.p)
        m1, m2 = pow(c, dp, self.p), pow(c, dq, self.q)
        h = (q_inv * (m1 - m2)) % self.p
        return m2 + h * self.q

    def to_pem(self) -> str:
        numbers = [
            0,
            self.n,
            self.e,
            self.d,
            self.p,
            self.q,
            self.d % (self.p - 1),
            self.d % (self.q - 1),
            mod_inverse(self.q, self.p),
        ]
        return encode_pem(numbers, PRIVATE_LABEL)

    @classmethod
    def from_pem(cls, pem: str) -> "RsaPrivateKey":
        _, n, e, d, p, q, *_ = decode_pem(pem, PRIVATE_LABEL, 9)
        if p * q != n:
            raise ValueError("Khóa riêng RSA không hợp lệ (p*q khác n).")
        return cls(n, e, d, p, q)


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _mgf1(seed: bytes, length: int) -> bytes:
    """Hàm sinh mặt nạ MGF1 với SHA-256."""
    blocks = (length + HASH_LEN - 1) // HASH_LEN
    output = b"".join(
        hashlib.sha256(seed + i.to_bytes(4, "big")).digest() for i in range(blocks)
    )
    return output[:length]


class RsaService:
    """Các thao tác RSA dùng cho giao diện và các module khác."""

    @staticmethod
    def generate_key_pair(bits: int = 2048) -> tuple[RsaPrivateKey, RsaPublicKey]:
        if bits < 1024 or bits % 2:
            raise ValueError("Kích thước khóa RSA phải là số chẵn và >= 1024 bit.")
        e = PUBLIC_EXPONENT
        while True:
            p = generate_prime(bits // 2)
            q = generate_prime(bits // 2)
            # p và q phải đủ xa nhau để chống phân tích Fermat
            if abs(p - q).bit_length() <= bits // 2 - 100:
                continue
            phi = (p - 1) * (q - 1)
            if phi % e == 0:  # e nguyên tố nên đây là điều kiện gcd(e, phi) != 1
                continue
            n = p * q
            if n.bit_length() != bits:
                continue
            private_key = RsaPrivateKey(n, e, mod_inverse(e, phi), p, q)
            return private_key, private_key.public_key()

    # ---------------- Mã hóa / giải mã (RSAES-OAEP) ----------------

    @staticmethod
    def max_block_size(key) -> int:
        return key.size_bytes - 2 * HASH_LEN - 2

    @staticmethod
    def encrypt(data: bytes, public_key: RsaPublicKey) -> bytes:
        """Mã hóa dữ liệu; dữ liệu dài được chia thành nhiều khối OAEP."""
        k = public_key.size_bytes
        step = RsaService.max_block_size(public_key)
        label_hash = hashlib.sha256(b"").digest()
        blocks = []
        for start in range(0, max(len(data), 1), step):
            chunk = data[start : start + step]
            padding = b"\x00" * (k - len(chunk) - 2 * HASH_LEN - 2)
            db = label_hash + padding + b"\x01" + chunk
            seed = secrets.token_bytes(HASH_LEN)
            masked_db = _xor(db, _mgf1(seed, len(db)))
            masked_seed = _xor(seed, _mgf1(masked_db, HASH_LEN))
            em = b"\x00" + masked_seed + masked_db
            c = pow(int.from_bytes(em, "big"), public_key.e, public_key.n)
            blocks.append(c.to_bytes(k, "big"))
        return b"".join(blocks)

    @staticmethod
    def decrypt(ciphertext: bytes, private_key: RsaPrivateKey) -> bytes:
        k = private_key.size_bytes
        error = ValueError("Giải mã RSA thất bại (sai khóa hoặc bản mã đã bị sửa).")
        if not ciphertext or len(ciphertext) % k:
            raise error
        label_hash = hashlib.sha256(b"").digest()
        plain = []
        for start in range(0, len(ciphertext), k):
            c = int.from_bytes(ciphertext[start : start + k], "big")
            if c >= private_key.n:
                raise error
            em = private_key.power(c).to_bytes(k, "big")
            masked_seed, masked_db = em[1 : 1 + HASH_LEN], em[1 + HASH_LEN :]
            seed = _xor(masked_seed, _mgf1(masked_db, HASH_LEN))
            db = _xor(masked_db, _mgf1(seed, len(masked_db)))
            rest = db[HASH_LEN:].lstrip(b"\x00")
            if em[0] != 0 or not hmac.compare_digest(db[:HASH_LEN], label_hash) or rest[:1] != b"\x01":
                raise error
            plain.append(rest[1:])
        return b"".join(plain)

    # ---------------- Ký / xác minh (RSASSA-PSS) ----------------

    @staticmethod
    def sign(data: bytes, private_key: RsaPrivateKey) -> bytes:
        em_bits = private_key.n.bit_length() - 1
        em_len = (em_bits + 7) // 8
        m_hash = hashlib.sha256(data).digest()
        salt = secrets.token_bytes(SALT_LEN)
        h = hashlib.sha256(b"\x00" * 8 + m_hash + salt).digest()
        db = b"\x00" * (em_len - SALT_LEN - HASH_LEN - 2) + b"\x01" + salt
        masked_db = bytearray(_xor(db, _mgf1(h, len(db))))
        masked_db[0] &= 0xFF >> (8 * em_len - em_bits)
        em = bytes(masked_db) + h + b"\xbc"
        s = private_key.power(int.from_bytes(em, "big"))
        return s.to_bytes(private_key.size_bytes, "big")

    @staticmethod
    def verify(data: bytes, signature: bytes, public_key: RsaPublicKey) -> bool:
        if len(signature) != public_key.size_bytes:
            return False
        s = int.from_bytes(signature, "big")
        if s >= public_key.n:
            return False
        em_bits = public_key.n.bit_length() - 1
        em_len = (em_bits + 7) // 8
        m = pow(s, public_key.e, public_key.n)
        if m.bit_length() > em_bits:
            return False
        em = m.to_bytes(em_len, "big")
        if em[-1] != 0xBC:
            return False
        masked_db, h = em[: em_len - HASH_LEN - 1], em[em_len - HASH_LEN - 1 : -1]
        db = bytearray(_xor(masked_db, _mgf1(h, len(masked_db))))
        db[0] &= 0xFF >> (8 * em_len - em_bits)
        ps_len = em_len - HASH_LEN - SALT_LEN - 2
        if bytes(db[: ps_len + 1]) != b"\x00" * ps_len + b"\x01":
            return False
        salt = bytes(db[-SALT_LEN:])
        m_hash = hashlib.sha256(data).digest()
        expected = hashlib.sha256(b"\x00" * 8 + m_hash + salt).digest()
        return hmac.compare_digest(h, expected)
