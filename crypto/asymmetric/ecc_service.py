"""ECC dùng thư viện pycryptodome: ECDSA (ký/xác minh) và ECDH (trao đổi khóa).

ECC không mã hóa trực tiếp, nên mã hóa ở đây theo mô hình lai ECIES:
ECDH (khóa tạm) -> HKDF-SHA256 -> AES-256-GCM.
"""

from Crypto.Cipher import AES
from Crypto.Hash import SHA256, SHA384, SHA512
from Crypto.Protocol.DH import key_agreement
from Crypto.Protocol.KDF import HKDF
from Crypto.PublicKey import ECC
from Crypto.Random import get_random_bytes
from Crypto.Signature import DSS

ECC_CURVES = ("P-256", "P-384", "P-521")
NONCE_SIZE = 12
TAG_SIZE = 16
HKDF_INFO = b"ecies-aes256gcm"

_HASH_BY_BITS = {224: SHA256, 256: SHA256, 384: SHA384, 521: SHA512}


def _kdf(shared_secret: bytes) -> bytes:
    return HKDF(shared_secret, 32, b"", SHA256, context=HKDF_INFO)


def _hash_for(key: ECC.EccKey, data: bytes):
    return _HASH_BY_BITS[key.pointQ.size_in_bits()].new(data)


class EccService:
    @staticmethod
    def generate_key_pair(curve: str = "P-256") -> tuple[ECC.EccKey, ECC.EccKey]:
        private_key = ECC.generate(curve=curve)
        return private_key, private_key.public_key()

    @staticmethod
    def to_pem(key: ECC.EccKey) -> str:
        return key.export_key(format="PEM") + "\n"

    @staticmethod
    def load_private_key(pem: str) -> ECC.EccKey:
        key = ECC.import_key(pem)
        if not key.has_private():
            raise ValueError("Đây không phải khóa riêng ECC.")
        return key

    @staticmethod
    def load_public_key(pem: str) -> ECC.EccKey:
        key = ECC.import_key(pem)
        if key.has_private():
            raise ValueError("Đây là khóa riêng, cần chọn tệp khóa công khai.")
        return key

    # ---------------- ECDH ----------------

    @staticmethod
    def shared_key(private_key: ECC.EccKey, peer_public_key: ECC.EccKey) -> bytes:
        """Khóa phiên 32 byte chung giữa hai bên (ECDH + HKDF-SHA256)."""
        return key_agreement(static_priv=private_key, static_pub=peer_public_key, kdf=_kdf)

    # ---------------- Mã hóa / giải mã (ECIES) ----------------

    @staticmethod
    def encrypt(data: bytes, public_key: ECC.EccKey) -> bytes:
        """Gói bản mã: [2 byte độ dài][khóa công khai tạm DER][nonce][tag][ciphertext]."""
        ephemeral = ECC.generate(curve=public_key.curve)
        key = key_agreement(eph_priv=ephemeral, static_pub=public_key, kdf=_kdf)
        eph_der = ephemeral.public_key().export_key(format="DER")
        header = len(eph_der).to_bytes(2, "big") + eph_der
        nonce = get_random_bytes(NONCE_SIZE)
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        cipher.update(header)
        ciphertext, tag = cipher.encrypt_and_digest(data)
        return header + nonce + tag + ciphertext

    @staticmethod
    def decrypt(packet: bytes, private_key: ECC.EccKey) -> bytes:
        try:
            end = 2 + int.from_bytes(packet[:2], "big")
            header = packet[:end]
            eph_public = ECC.import_key(header[2:])
            nonce = packet[end : end + NONCE_SIZE]
            tag = packet[end + NONCE_SIZE : end + NONCE_SIZE + TAG_SIZE]
            ciphertext = packet[end + NONCE_SIZE + TAG_SIZE :]
            key = key_agreement(static_priv=private_key, eph_pub=eph_public, kdf=_kdf)
            cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
            cipher.update(header)
            return cipher.decrypt_and_verify(ciphertext, tag)
        except (ValueError, TypeError, IndexError) as exc:
            raise ValueError("Giải mã ECC thất bại (sai khóa hoặc bản mã đã bị sửa).") from exc

    # ---------------- ECDSA ----------------

    @staticmethod
    def sign(data: bytes, private_key: ECC.EccKey) -> bytes:
        return DSS.new(private_key, "fips-186-3").sign(_hash_for(private_key, data))

    @staticmethod
    def verify(data: bytes, signature: bytes, public_key: ECC.EccKey) -> bool:
        try:
            DSS.new(public_key, "fips-186-3").verify(_hash_for(public_key, data), signature)
            return True
        except (ValueError, TypeError):
            return False
