"""Mã hóa/giải mã khóa RSA theo chuẩn PKCS#1 (DER + PEM) để lưu và tải từ tệp."""

import base64
import binascii
import re

PUBLIC_LABEL = "RSA PUBLIC KEY"
PRIVATE_LABEL = "RSA PRIVATE KEY"


def _encode_length(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _encode_integer(value: int) -> bytes:
    # Thêm byte 0x00 ở đầu khi bit cao nhất bằng 1 (INTEGER trong DER có dấu)
    raw = value.to_bytes(value.bit_length() // 8 + 1, "big")
    return b"\x02" + _encode_length(len(raw)) + raw


def _read_tlv(data: bytes, pos: int, expected_tag: int) -> tuple[bytes, int]:
    if pos + 2 > len(data) or data[pos] != expected_tag:
        raise ValueError("Khóa RSA sai định dạng DER.")
    length = data[pos + 1]
    pos += 2
    if length & 0x80:
        count = length & 0x7F
        length = int.from_bytes(data[pos : pos + count], "big")
        pos += count
    if pos + length > len(data):
        raise ValueError("Khóa RSA bị thiếu dữ liệu.")
    return data[pos : pos + length], pos + length


def encode_pem(numbers: list[int], label: str) -> str:
    body = b"".join(_encode_integer(n) for n in numbers)
    der = b"\x30" + _encode_length(len(body)) + body
    text = base64.b64encode(der).decode("ascii")
    lines = [text[i : i + 64] for i in range(0, len(text), 64)]
    return "\n".join([f"-----BEGIN {label}-----", *lines, f"-----END {label}-----"]) + "\n"


def decode_pem(pem: str, label: str, count: int) -> list[int]:
    match = re.search(f"-----BEGIN {label}-----(.*?)-----END {label}-----", pem, re.S)
    if not match:
        raise ValueError(f"Không tìm thấy khối PEM '{label}'.")
    try:
        der = base64.b64decode("".join(match.group(1).split()), validate=True)
    except binascii.Error as exc:
        raise ValueError("Nội dung Base64 của khóa bị hỏng.") from exc

    body, _ = _read_tlv(der, 0, 0x30)
    numbers, pos = [], 0
    while pos < len(body):
        raw, pos = _read_tlv(body, pos, 0x02)
        numbers.append(int.from_bytes(raw, "big"))
    if len(numbers) != count:
        raise ValueError("Khóa RSA không đủ tham số.")
    return numbers
