"""Kiểm thử Base64 độc lập, chỉ ghi trong thư mục tạm."""

import base64
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from security.base64_service import decode_file, decode_text, encode_file, encode_text


class TextTests(unittest.TestCase):
    def test_lab5(self):
        encoded = "aHV0ZWNoIHVuaXZlcnNpdHk="
        self.assertEqual(encode_text("hutech university"), encoded)
        self.assertEqual(decode_text(" " + encoded + "\r\n"), "hutech university")

    def test_unicode(self):
        self.assertEqual(encode_text("Nguyễn Tấn Quyền"), "Tmd1eeG7hW4gVOG6pW4gUXV54buBbg==")
        text = "  Tiếng Việt 🌏\n\x00 "
        self.assertEqual(decode_text(encode_text(text)), text)

    def test_empty(self):
        self.assertEqual(encode_text(""), "")
        self.assertEqual(decode_text(""), "")

    def test_invalid_base64(self):
        for text in ("%%%", "TQ", "TQ==QQ==", "T Q==", "ệ"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                decode_text(text)

    def test_binary_is_not_text(self):
        with self.assertRaisesRegex(ValueError, "UTF-8"):
            decode_text("/w==")


class FileTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.source = Path(tmp.name) / "dữ liệu.bin"
        self.encoded = Path(tmp.name) / "data.txt"
        self.result = Path(tmp.name) / "khôi phục.bin"

    def round_trip(self, data):
        self.source.write_bytes(data)
        self.assertEqual(encode_file(self.source, self.encoded), self.encoded)
        self.assertEqual(self.encoded.read_bytes(), base64.b64encode(data))
        self.assertEqual(decode_file(self.encoded, self.result), self.result)
        self.assertEqual(self.result.read_bytes(), data)
        self.assertEqual(self.source.read_bytes(), data)

    def test_empty_file(self):
        self.round_trip(b"")

    def test_binary_multiple_blocks(self):
        self.round_trip(bytes(range(256)) * 513 + b"\x00\xff")

    def test_png(self):
        # Ảnh PNG 1 x 1 dùng làm dữ liệu mẫu, không cần Pillow.
        self.round_trip(base64.b64decode(
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk"
            "+A8AAQUBAScY42YAAAAASUVORK5CYII="
        ))

    def test_padding_across_blocks(self):
        data = b"x" * (48 * 1024 - 2)
        self.encoded.write_bytes(b" " + base64.b64encode(data) + b"\r\n")
        decode_file(self.encoded, self.result)
        self.assertEqual(self.result.read_bytes(), data)

    def test_invalid_tail_does_not_leave_output(self):
        for data in (b"A" * 65536 + b"!", b"AAAA" * 16383 + b"TQ==TQ==", b"%%%?"):
            with self.subTest(size=len(data)):
                self.encoded.write_bytes(data)
                with self.assertRaises(ValueError):
                    decode_file(self.encoded, self.result)
                self.assertFalse(self.result.exists())

    def test_no_overwrite(self):
        self.source.write_bytes(b"TQ==")
        self.result.write_bytes(b"original")
        for action in (encode_file, decode_file):
            for destination in (self.source, self.result):
                with self.assertRaises(FileExistsError):
                    action(self.source, destination)
        self.assertEqual(self.source.read_bytes(), b"TQ==")
        self.assertEqual(self.result.read_bytes(), b"original")

    def test_missing_source(self):
        with self.assertRaises(FileNotFoundError):
            encode_file(self.source, self.result)
        self.assertFalse(self.result.exists())
