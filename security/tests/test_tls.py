"""Thử TLS qua TCP loopback với chứng chỉ tạm, không dùng server chat."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import socket
import ssl
from tempfile import TemporaryDirectory
import unittest

from security.certificate_service import generate_certificate
from security.tls_service import (
    connection_info, create_client_context, create_server_context,
    wrap_client_socket, wrap_server_socket,
)


class TLSTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cert, key = generate_certificate(Path(tmp.name))
        cls.server = create_server_context(cert, key)
        cls.client = create_client_context(cert)

    def exchange(self, hostname, client):
        with socket.create_server(("127.0.0.1", 0)) as listener:
            listener.settimeout(5)

            def echo():
                raw, _ = listener.accept()
                with raw:
                    raw.settimeout(5)
                    with wrap_server_socket(raw, self.server) as tls:
                        with tls.makefile("rb") as stream:
                            tls.sendall(stream.readline(256))

            with ThreadPoolExecutor(1) as pool:
                task = pool.submit(echo)
                with socket.create_connection(listener.getsockname(), timeout=5) as raw:
                    with wrap_client_socket(raw, client, hostname) as tls:
                        data = "Xin chào Quyền!\n".encode()
                        tls.sendall(data)
                        with tls.makefile("rb") as stream:
                            self.assertEqual(stream.readline(256), data)
                        info = connection_info(tls)
                        self.assertIn(info["version"], ("TLSv1.2", "TLSv1.3"))
                        self.assertTrue(info["cipher"])
                        self.assertIn(("DNS", "localhost"), info["peer_certificate"]["subjectAltName"])
                task.result()

    def test_localhost_and_ip(self):
        for host in ("localhost", "127.0.0.1"):
            with self.subTest(host=host):
                self.exchange(host, self.client)

    def test_wrong_hostname(self):
        with self.assertRaises(ssl.SSLCertVerificationError):
            self.exchange("wrong.invalid", self.client)

    def test_untrusted_certificate(self):
        with TemporaryDirectory() as tmp:
            other, _ = generate_certificate(Path(tmp))
            with self.assertRaises(ssl.SSLCertVerificationError):
                self.exchange("localhost", create_client_context(other))

    def test_context_policy(self):
        self.assertEqual(self.client.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(self.client.check_hostname)
        for context in (self.server, self.client):
            self.assertGreaterEqual(context.minimum_version, ssl.TLSVersion.TLSv1_2)

    def test_three_parallel_connections(self):
        with ThreadPoolExecutor(3) as pool:
            tasks = [pool.submit(self.exchange, "localhost", self.client) for _ in range(3)]
            for task in tasks:
                task.result()
