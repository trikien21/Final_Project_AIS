"""Kiểm thử LSB trên ảnh tổng hợp trong thư mục tạm."""

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from PIL import Image

from security.lsb_service import capacity_bytes, decode_image, encode_image


class LSBTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.source = Path(tmp.name) / "gốc.png"
        self.output = Path(tmp.name) / "kết quả.png"
        Image.new("RGB", (32, 16), (100, 151, 200)).save(self.source)

    def test_round_trip(self):
        original = self.source.read_bytes()
        for i, text in enumerate(("HUTECH", "Nguyễn Tấn Quyền", " 🐍\n\x00🌍 ")):
            with self.subTest(text=text):
                path = self.output.with_name(f"{i}.PNG")
                self.assertEqual(encode_image(self.source, text, path), path)
                self.assertEqual(decode_image(path), text)
        self.assertEqual(self.source.read_bytes(), original)

    def test_rgba_alpha_and_rgb(self):
        image = Image.new("RGBA", (32, 16), (255, 12, 0, 128))
        image.putpixel((0, 0), (10, 20, 30, 0))
        image.save(self.source)
        encode_image(self.source, "abc", self.output)
        with Image.open(self.output) as result:
            self.assertEqual(result.mode, "RGBA")
            self.assertEqual(result.size, image.size)
            self.assertEqual(result.getchannel("A").tobytes(), image.getchannel("A").tobytes())
            for a, b in zip(image.tobytes(), result.tobytes()):
                self.assertLessEqual(a ^ b, 1)
        self.assertEqual(decode_image(self.output), "abc")

    def test_exact_capacity(self):
        Image.new("RGB", (8, 5)).save(self.source)
        self.assertEqual(capacity_bytes(self.source), 3)
        encode_image(self.source, "ệ", self.output)
        self.assertEqual(decode_image(self.output), "ệ")

    def test_excess_utf8_bytes(self):
        Image.new("RGB", (8, 5)).save(self.source)
        with self.assertRaises(ValueError):
            encode_image(self.source, "ệa", self.output)
        self.assertFalse(self.output.exists())

    def test_empty(self):
        with self.assertRaises(ValueError):
            encode_image(self.source, "", self.output)
        self.assertFalse(self.output.exists())

    def test_tiny(self):
        Image.new("RGB", (1, 1)).save(self.source)
        self.assertEqual(capacity_bytes(self.source), 0)
        with self.assertRaises(ValueError):
            decode_image(self.source)

    def test_no_message(self):
        with self.assertRaisesRegex(ValueError, "LSB1"):
            decode_image(self.source)

    def test_invalid_image(self):
        self.source.write_bytes(b"not a PNG")
        with self.assertRaises(ValueError):
            decode_image(self.source)

    def test_unsupported_mode(self):
        Image.new("L", (32, 16)).save(self.source)
        with self.assertRaises(ValueError):
            encode_image(self.source, "abc", self.output)

    def test_output_must_be_png(self):
        with self.assertRaises(ValueError):
            encode_image(self.source, "abc", self.output.with_suffix(".jpg"))

    def test_no_overwrite(self):
        original = self.source.read_bytes()
        with self.assertRaises(FileExistsError):
            encode_image(self.source, "abc", self.source)
        self.assertEqual(self.source.read_bytes(), original)

    def test_corruption(self):
        encode_image(self.source, "abc", self.output)
        with Image.open(self.output) as result:
            image = result.copy()
        # Sau 12 byte đầu, byte văn bản đầu tiên bắt đầu ở pixel thứ 33.
        r, g, b = image.getpixel((0, 1))
        image.putpixel((0, 1), (r ^ 1, g, b))
        image.save(self.output)
        with self.assertRaisesRegex(ValueError, "CRC32"):
            decode_image(self.output)
