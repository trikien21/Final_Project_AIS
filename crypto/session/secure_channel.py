"""Đóng gói và mở gói tin nhắn/tệp an toàn cho kênh truyền thông.

Kết hợp đầy đủ:
- AES-256-GCM (bảo mật + tag toàn vẹn, nonce 12 byte ngẫu nhiên)
- SHA-256 (kiểm tra toàn vẹn dữ liệu gốc)
- Chữ ký số RSA-SHA256 (xác thực người gửi + chống chối bỏ)

Schema JSON chuẩn (dùng UTF-8 + Base64 cho mọi trường nhị phân) để ghép trực tiếp
với module `network/` của Dương.
"""

import base64
import hmac
from pathlib import Path

from .aes_cipher import decrypt_bytes, encrypt_bytes
from .integrity_sign import SignatureService, sha256_bytes


def pack_secure_message(
    session_key: bytes,
    sender: str,
    message: str,
    sender_private_key_pem: bytes,
) -> dict[str, str]:
    """Đóng gói tin nhắn văn bản thành dict JSON-ready đã ký và mã hóa."""
    plaintext = message.encode("utf-8")
    digest_hex = sha256_bytes(plaintext)
    signature = SignatureService.sign_bytes(plaintext, sender_private_key_pem)
    encrypted = encrypt_bytes(session_key, plaintext)
    return {
        "type": "chat_message",
        "sender": sender,
        "nonce": base64.b64encode(encrypted["nonce"]).decode("ascii"),
        "tag": base64.b64encode(encrypted["tag"]).decode("ascii"),
        "ciphertext": base64.b64encode(encrypted["ciphertext"]).decode("ascii"),
        "sha256": digest_hex,
        "signature": base64.b64encode(signature).decode("ascii"),
    }


def unpack_secure_message(
    session_key: bytes,
    packet: dict,
    sender_public_key_pem: bytes,
) -> dict:
    """Giải mã, kiểm tra tag GCM, SHA-256 và chữ ký số.

    Trả về dict gồm:
    - ok (bool): True chỉ khi cả giải mã, hash và chữ ký đều hợp lệ.
    - message (str | None): Nội dung tin nhắn UTF-8 nếu hợp lệ.
    - warning (str | None): Thông báo cảnh báo rõ ràng để UI hiển thị nếu sai.
    - hash_valid (bool)
    - signature_valid (bool)
    """
    required = ("nonce", "tag", "ciphertext", "sha256", "signature")
    if any(field not in packet for field in required):
        return {
            "ok": False,
            "message": None,
            "warning": "Cảnh báo: Gói tin thiếu trường dữ liệu bắt buộc.",
            "hash_valid": False,
            "signature_valid": False,
        }

    try:
        nonce = base64.b64decode(packet["nonce"])
        tag = base64.b64decode(packet["tag"])
        ciphertext = base64.b64decode(packet["ciphertext"])
        signature = base64.b64decode(packet["signature"])
    except Exception:
        return {
            "ok": False,
            "message": None,
            "warning": "Cảnh báo: Dữ liệu Base64 trong gói tin bị hỏng.",
            "hash_valid": False,
            "signature_valid": False,
        }

    try:
        plaintext = decrypt_bytes(session_key, nonce, ciphertext, tag)
    except ValueError:
        return {
            "ok": False,
            "message": None,
            "warning": "Cảnh báo: Giải mã AES-GCM thất bại (khóa sai hoặc gói tin đã bị chỉnh sửa).",
            "hash_valid": False,
            "signature_valid": False,
        }

    actual_hash = sha256_bytes(plaintext)
    hash_valid = hmac.compare_digest(actual_hash, str(packet["sha256"]))
    signature_valid = SignatureService.verify_bytes(
        plaintext, signature, sender_public_key_pem
    )

    if not hash_valid and not signature_valid:
        warning = "Cảnh báo: Cả giá trị băm SHA-256 và chữ ký số đều không hợp lệ!"
    elif not hash_valid:
        warning = "Cảnh báo: Kiểm tra toàn vẹn SHA-256 thất bại!"
    elif not signature_valid:
        warning = "Cảnh báo: Chữ ký số không hợp lệ! Không xác thực được người gửi."
    else:
        warning = None

    if warning is not None:
        return {
            "ok": False,
            "message": None,
            "warning": warning,
            "hash_valid": hash_valid,
            "signature_valid": signature_valid,
        }

    return {
        "ok": True,
        "message": plaintext.decode("utf-8"),
        "warning": None,
        "hash_valid": True,
        "signature_valid": True,
    }


def pack_secure_file(
    session_key: bytes,
    sender: str,
    file_path: str,
    sender_private_key_pem: bytes,
) -> dict:
    """Đóng gói tệp tin nhị phân thành dict JSON-ready đã ký và mã hóa."""
    path = Path(file_path)
    data = path.read_bytes()
    digest_hex = sha256_bytes(data)
    signature = SignatureService.sign_bytes(data, sender_private_key_pem)
    encrypted = encrypt_bytes(session_key, data)
    return {
        "type": "file",
        "sender": sender,
        "filename": path.name,
        "file_size": len(data),
        "nonce": base64.b64encode(encrypted["nonce"]).decode("ascii"),
        "tag": base64.b64encode(encrypted["tag"]).decode("ascii"),
        "ciphertext": base64.b64encode(encrypted["ciphertext"]).decode("ascii"),
        "sha256": digest_hex,
        "signature": base64.b64encode(signature).decode("ascii"),
    }


def unpack_secure_file(
    session_key: bytes,
    packet: dict,
    sender_public_key_pem: bytes,
    output_dir: str,
) -> dict:
    """Giải mã, kiểm tra toàn vẹn/chữ ký tệp tin và lưu vào `output_dir` nếu hợp lệ."""
    required = ("filename", "nonce", "tag", "ciphertext", "sha256", "signature")
    if any(field not in packet for field in required):
        return {
            "ok": False,
            "file_path": None,
            "warning": "Cảnh báo: Gói tệp tin thiếu trường dữ liệu bắt buộc.",
            "hash_valid": False,
            "signature_valid": False,
        }

    try:
        nonce = base64.b64decode(packet["nonce"])
        tag = base64.b64decode(packet["tag"])
        ciphertext = base64.b64decode(packet["ciphertext"])
        signature = base64.b64decode(packet["signature"])
    except Exception:
        return {
            "ok": False,
            "file_path": None,
            "warning": "Cảnh báo: Dữ liệu Base64 trong gói tệp bị hỏng.",
            "hash_valid": False,
            "signature_valid": False,
        }

    try:
        data = decrypt_bytes(session_key, nonce, ciphertext, tag)
    except ValueError:
        return {
            "ok": False,
            "file_path": None,
            "warning": "Cảnh báo: Giải mã tệp AES-GCM thất bại (tệp có thể đã bị chỉnh sửa).",
            "hash_valid": False,
            "signature_valid": False,
        }

    actual_hash = sha256_bytes(data)
    hash_valid = hmac.compare_digest(actual_hash, str(packet["sha256"]))
    signature_valid = SignatureService.verify_bytes(
        data, signature, sender_public_key_pem
    )

    if not hash_valid or not signature_valid:
        return {
            "ok": False,
            "file_path": None,
            "warning": "Cảnh báo: Tệp nhận được không toàn vẹn hoặc chữ ký số không hợp lệ!",
            "hash_valid": hash_valid,
            "signature_valid": signature_valid,
        }

    # Chống path traversal khi lấy tên file từ gói mạng
    safe_name = Path(str(packet["filename"])).name
    target_dir = Path(output_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    out_path = target_dir / safe_name
    out_path.write_bytes(data)
    return {
        "ok": True,
        "file_path": str(out_path),
        "warning": None,
        "hash_valid": True,
        "signature_valid": True,
    }
