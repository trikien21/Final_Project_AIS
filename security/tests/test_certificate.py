"""Kiểm tra chứng chỉ lab trong thư mục tạm."""

from pathlib import Path
import ssl
from tempfile import TemporaryDirectory
import unittest

from security.certificate_service import generate_certificate
from security.tls_service import create_server_context


class CertificateTests(unittest.TestCase):
    def test_refuse_overwrite(self):
        for filename in ("server.key", "server.crt"):
            with self.subTest(filename=filename), TemporaryDirectory() as tmp:
                path = Path(tmp) / filename
                path.write_bytes(b"existing")
                with self.assertRaises(FileExistsError):
                    generate_certificate(Path(tmp))
                self.assertEqual(path.read_bytes(), b"existing")
                self.assertEqual(list(Path(tmp).iterdir()), [path])

    def test_missing_files(self):
        with TemporaryDirectory() as tmp:
            cert, key = generate_certificate(Path(tmp))
            for paths in ((cert, Path(tmp) / "missing"), (Path(tmp) / "missing", key)):
                with self.assertRaises(FileNotFoundError):
                    create_server_context(*paths)

    def test_mismatched_key(self):
        with TemporaryDirectory() as tmp:
            cert, _ = generate_certificate(Path(tmp) / "first")
            _, key = generate_certificate(Path(tmp) / "second")
            with self.assertRaises(ssl.SSLError):
                create_server_context(cert, key)
