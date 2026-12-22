"""Mã hóa đối xứng AES-256-GCM cho tin nhắn và tệp tin.

Tham khảo `bmttnc-hutech-2380600715/Lab-04/aes_rsa_socket/` (sử dụng pycryptodome),
nhưng nâng cấp từ AES-CBC sang AES-256-GCM:
- Chế độ hoạt động: AES-256-GCM (AEAD - vừa mã hóa vừa xác thực toàn vẹn).
- Cách sinh nonce: sinh mới 12 byte (96-bit) ngẫu nhiên mật mã bằng
  `Crypto.Random.get_random_bytes(12)` cho MỖI lần mã hóa.
- Định dạng tệp mã hóa: [12-byte nonce][16-byte tag][ciphertext].
"""

import base64
from pathlib import Path

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

KEY_SIZE = 32     # 256-bit AES key
NONCE_SIZE = 12   # 96-bit nonce (khuyến nghị cho GCM)
TAG_SIZE = 16     # 128-bit authentication tag


def _validate_key(key: bytes) -> None:
    if not isinstance(key, (bytes, bytearray)) or len(key) != KEY_SIZE:
        raise ValueError(f"Khóa AES-256 phải có đúng {KEY_SIZE} byte.")


def encrypt_bytes(key: bytes, plaintext: bytes) -> dict[str, bytes]:
    """Mã hóa dữ liệu bytes bằng AES-256-GCM với nonce 12 byte ngẫu nhiên."""
    _validate_key(key)
    nonce = get_random_bytes(NONCE_SIZE)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return {"nonce": nonce, "ciphertext": ciphertext, "tag": tag}


def decrypt_bytes(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes) -> bytes:
    """Giải mã và xác thực tag AES-256-GCM. Raise ValueError nếu dữ liệu bị sửa."""
    _validate_key(key)
    if len(nonce) != NONCE_SIZE:
        raise ValueError(f"Nonce AES-GCM phải có đúng {NONCE_SIZE} byte.")
    if len(tag) != TAG_SIZE:
        raise ValueError(f"Tag AES-GCM phải có đúng {TAG_SIZE} byte.")
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(ciphertext, tag)


def encrypt_message(key: bytes, message: str) -> dict[str, str]:
    """Mã hóa chuỗi UTF-8 và trả về dict Base64 sẵn sàng gửi qua JSON."""
    encrypted = encrypt_bytes(key, message.encode("utf-8"))
    return {
        "nonce": base64.b64encode(encrypted["nonce"]).decode("ascii"),
        "tag": base64.b64encode(encrypted["tag"]).decode("ascii"),
        "ciphertext": base64.b64encode(encrypted["ciphertext"]).decode("ascii"),
    }


def decrypt_message(key: bytes, payload: dict[str, str]) -> str:
    """Giải mã dict Base64 (nonce, tag, ciphertext) về chuỗi UTF-8."""
    nonce = base64.b64decode(payload["nonce"])
    tag = base64.b64decode(payload["tag"])
    ciphertext = base64.b64decode(payload["ciphertext"])
    plaintext = decrypt_bytes(key, nonce, ciphertext, tag)
    return plaintext.decode("utf-8")


def encrypt_file(key: bytes, input_path: str, output_path: str) -> dict[str, str]:
    """Mã hóa tệp tin nhị phân sang định dạng [nonce(12)][tag(16)][ciphertext]."""
    data = Path(input_path).read_bytes()
    encrypted = encrypt_bytes(key, data)
    out_file = Path(output_path)
    out_file.parent.mkdir(parents=True, exist_ok=True)
    out_file.write_bytes(encrypted["nonce"] + encrypted["tag"] + encrypted["ciphertext"])
    return {
        "nonce": base64.b64encode(encrypted["nonce"]).decode("ascii"),
        "tag": base64.b64encode(encrypted["tag"]).decode("ascii"),
        "output_path": str(out_file),
    }


def decrypt_file(key: bytes, input_path: str, output_path: str) -> None:
    """Giải mã tệp tin định dạng [nonce(12)][tag(16)][ciphertext]."""
    raw = Path(input_path).read_bytes()
    if len(raw) < NONCE_SIZE + TAG_SIZE:
        raise ValueError("Tệp mã hóa không hợp lệ hoặc bị cắt cụt.")
    nonce = raw[:NONCE_SIZE]
    tag = raw[NONCE_SIZE : NONCE_SIZE + TAG_SIZE]
    ciphertext = raw[NONCE_SIZE + TAG_SIZE :]
    plaintext = decrypt_bytes(key, nonce, ciphertext, tag)
    out_file = Path(output_path)
    out_file.parent.mkdir(parents=True, exist_ok=True)
    out_file.write_bytes(plaintext)
