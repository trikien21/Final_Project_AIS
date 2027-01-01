"""Base64 chuẩn cho văn bản UTF-8 và tệp nhị phân (Lab 5, mục 5.5.1)."""

import base64
import binascii
from collections.abc import Iterator
from pathlib import Path
from typing import BinaryIO


def _decode(encoded: bytes) -> bytes:
    try:
        return base64.b64decode(encoded, validate=True)
    except binascii.Error as exc:
        raise ValueError("Dữ liệu Base64 không hợp lệ. Kiểm tra ký tự và dấu =.") from exc


def encode_text(text: str) -> str:
    """Giữ nguyên khoảng trắng, xuống dòng và ký tự Unicode của văn bản."""
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def decode_text(encoded: str) -> str:
    """Bỏ khoảng trắng hai đầu chuỗi Base64, sau đó khôi phục UTF-8."""
    data = _decode(encoded.strip().encode("utf-8"))
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("Dữ liệu không phải văn bản UTF-8. Hãy dùng decode_file.") from exc


def _decoded_blocks(reader: BinaryIO) -> Iterator[bytes]:
    """Bỏ khoảng trắng hai đầu tệp, giữ nhóm 4 ký tự qua ranh giới khối."""
    started = ended = False
    pending = b""
    while chunk := reader.read(64 * 1024):
        if not started:
            chunk = chunk.lstrip()
            started = bool(chunk)
        content = chunk.rstrip()
        if ended and content:
            raise ValueError("Có dữ liệu sau phần kết thúc Base64.")
        data = pending + content
        size = len(data) // 4 * 4
        block, pending = data[:size], data[size:]
        ended = ended or len(content) < len(chunk) or b"=" in block
        yield _decode(block)
    if pending:
        raise ValueError("Độ dài Base64 không hợp lệ.")


def _convert_file(source: str | Path, destination: str | Path, *, decode: bool) -> Path:
    target = Path(destination)
    with Path(source).open("rb") as reader:
        writer = target.open("xb")
        try:
            with writer:
                if decode:
                    for block in _decoded_blocks(reader):
                        writer.write(block)
                else:
                    # 48 KiB chia hết cho 3 nên chỉ khối cuối có thể cần padding.
                    while chunk := reader.read(48 * 1024):
                        writer.write(base64.b64encode(chunk))
        except BaseException:
            # Chỉ xóa tệp vừa tạo độc quyền nếu chuyển đổi bị gián đoạn.
            target.unlink(missing_ok=True)
            raise
    return target


def encode_file(input_path: str | Path, output_path: str | Path) -> Path:
    """Ghi Base64 ASCII một dòng vào tệp mới, không ghi đè tệp có sẵn."""
    return _convert_file(input_path, output_path, decode=False)


def decode_file(input_path: str | Path, output_path: str | Path) -> Path:
    """Khôi phục dữ liệu nhị phân vào tệp mới, giữ nguyên từng byte."""
    return _convert_file(input_path, output_path, decode=True)


def main() -> None:
    """Chạy thử từ terminal mà không cần giao diện Qt."""
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(required=True)
    for name, function in (("encode-text", encode_text), ("decode-text", decode_text)):
        command = commands.add_parser(name)
        command.add_argument("text")
        command.set_defaults(action=function)
    for name, function in (("encode-file", encode_file), ("decode-file", decode_file)):
        command = commands.add_parser(name)
        command.add_argument("source")
        command.add_argument("destination")
        command.set_defaults(action=function)
    args = parser.parse_args()
    try:
        if hasattr(args, "text"):
            print(args.action(args.text))
        else:
            print(args.action(args.source, args.destination))
    except (OSError, ValueError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
