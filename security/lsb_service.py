"""Giấu văn bản UTF-8 trong ba kênh RGB của ảnh PNG (Lab 5, mục 5.5.4)."""

from collections.abc import Iterator
from contextlib import contextmanager
from itertools import islice
from pathlib import Path
from struct import Struct
from zlib import crc32

from PIL import Image, UnidentifiedImageError


_MAGIC = b"LSB1"
_HEADER = Struct(">4sII")  # Dấu nhận diện, số byte UTF-8, CRC32.


@contextmanager
def _open_png(path: str | Path) -> Iterator[Image.Image]:
    try:
        image = Image.open(path, formats=["PNG"])
    except UnidentifiedImageError as exc:
        raise ValueError("Tệp không phải ảnh PNG hợp lệ.") from exc
    with image:
        if image.mode not in ("RGB", "RGBA") or image.is_animated:
            raise ValueError("Chỉ hỗ trợ ảnh PNG tĩnh RGB hoặc RGBA.")
        image.load()
        yield image


def _capacity(image: Image.Image) -> int:
    return max(0, image.width * image.height * 3 // 8 - _HEADER.size)


def capacity_bytes(image_path: str | Path) -> int:
    """Số byte thông điệp tối đa sau khi trừ phần đầu 12 byte."""
    with _open_png(image_path) as image:
        return _capacity(image)


def encode_image(
    image_path: str | Path, message: str, output_path: str | Path
) -> Path:
    """Ghi ảnh PNG mới và trả về đường dẫn. Không ghi đè tệp đã có."""
    if not message:
        raise ValueError("Thông điệp không được rỗng.")
    destination = Path(output_path)
    if destination.suffix.lower() != ".png":
        raise ValueError("Ảnh kết quả phải có đuôi .png.")
    payload = message.encode("utf-8")
    with _open_png(image_path) as image:
        capacity = _capacity(image)
        if len(payload) > capacity:
            raise ValueError(f"Cần {len(payload)} byte, ảnh chỉ chứa được {capacity} byte.")
        frame = _HEADER.pack(_MAGIC, len(payload), crc32(payload)) + payload
        pixels = image.load()
        for index in range((len(frame) * 8 + 2) // 3):
            y, x = divmod(index, image.width)
            pixel = list(pixels[x, y])
            for channel in range(3):
                offset = index * 3 + channel
                if offset == len(frame) * 8:
                    break
                bit = (frame[offset // 8] >> (7 - offset % 8)) & 1
                pixel[channel] = (pixel[channel] & 0xFE) | bit
            pixels[x, y] = tuple(pixel)

        with destination.open("xb") as output:
            image.save(output, format="PNG")
    return destination


def _read_bytes(image: Image.Image) -> Iterator[int]:
    """Duyệt theo hàng, đọc R, G, B và ghép bit cao trước."""
    pixels = image.load()
    value = count = 0
    for y in range(image.height):
        for x in range(image.width):
            for channel in pixels[x, y][:3]:
                value = (value << 1) | (channel & 1)
                count += 1
                if count == 8:
                    yield value
                    value = count = 0


def decode_image(image_path: str | Path) -> str:
    """Đọc thông điệp LSB1 và từ chối độ dài hoặc CRC32 không hợp lệ."""
    with _open_png(image_path) as image:
        capacity = _capacity(image)
        if not capacity:
            raise ValueError("Ảnh quá nhỏ để chứa thông điệp.")
        stream = _read_bytes(image)
        magic, length, checksum = _HEADER.unpack(bytes(islice(stream, _HEADER.size)))
        if magic != _MAGIC:
            raise ValueError("Không tìm thấy thông điệp LSB1.")
        if not 0 < length <= capacity:
            raise ValueError("Độ dài thông điệp không hợp lệ.")
        payload = bytes(islice(stream, length))
        if crc32(payload) != checksum:
            raise ValueError("Thông điệp bị hỏng (CRC32 không khớp).")
        return payload.decode("utf-8")
