"""Tự cài đặt giao thức thỏa thuận khóa Diffie-Hellman (DH) theo RFC 3526 Group 14.

Tham khảo luồng trao đổi khóa trong `bmttnc-hutech-2380600715/Lab-04/dh_key_pair/`,
nhưng tự cài đặt toàn bộ phép toán modulo bằng `pow(base, exp, mod)` và `secrets`
(không dùng module `dh` có sẵn của thư viện).
"""

import hashlib
import secrets

# Số nguyên tố an toàn 2048-bit MODP theo RFC 3526 Section 3 (Group 14)
RFC3526_GROUP14_P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF",
    16,
)

DH_GENERATOR = 2


class DiffieHellmanPeer:
    """Đại diện một bên (Client hoặc Server) tham gia trao đổi khóa Diffie-Hellman."""

    def __init__(self, p: int = RFC3526_GROUP14_P, g: int = DH_GENERATOR):
        if p <= 3 or g <= 1 or g >= p - 1:
            raise ValueError("Tham số Diffie-Hellman (p, g) không hợp lệ.")
        self.p = p
        self.g = g
        # Khóa bí mật ngẫu nhiên trong khoảng [2, p - 2]
        self._private_key = secrets.randbelow(p - 3) + 2
        self._public_key = pow(self.g, self._private_key, self.p)

    @property
    def public_key(self) -> int:
        return self._public_key

    def compute_shared_secret(self, peer_public_key: int) -> int:
        """Tính bí mật chung s = (peer_public_key ^ private_key) mod p.

        Kiểm tra khóa công khai đối phương nằm trong khoảng an toàn (1 < pub < p - 1)
        để tránh khóa tầm thường (0, 1, p - 1).
        """
        if not isinstance(peer_public_key, int):
            raise TypeError("Khóa công khai DH phải là số nguyên.")
        if peer_public_key <= 1 or peer_public_key >= self.p - 1:
            raise ValueError("Khóa công khai DH không hợp lệ (ngoài khoảng an toàn).")
        return pow(peer_public_key, self._private_key, self.p)

    def derive_session_key(self, peer_public_key: int, key_length: int = 32) -> bytes:
        """Dẫn xuất khóa phiên đối xứng (mặc định 32 byte cho AES-256) bằng SHA-256."""
        if key_length <= 0 or key_length > 32:
            raise ValueError("key_length phải nằm trong khoảng 1..32 byte.")
        shared_secret = self.compute_shared_secret(peer_public_key)
        byte_len = (self.p.bit_length() + 7) // 8
        shared_bytes = shared_secret.to_bytes(byte_len, byteorder="big")
        return hashlib.sha256(shared_bytes).digest()[:key_length]
