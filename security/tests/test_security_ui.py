"""Kiểm tra UI không cần màn hình, không dùng dữ liệu người dùng."""
import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PIL import Image
from PyQt5.QtWidgets import QApplication, QFileDialog
from ui.security.security_widget import SecurityWidget


class SecurityUiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.view = SecurityWidget()
        self.addCleanup(self.view.close)
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.src = Path(folder.name) / "source.png"
        Image.new("RGBA", (24, 24), (10, 55, 80, 200)).save(self.src)

    def test_tls_disconnected(self):
        tls = self.view.tls
        tls.refresh()
        self.assertIn("Chưa có phiên", tls.status.text())
        self.assertTrue(all(item.text() == "—" for item in tls.values))

    def test_base64_text(self):
        tab = self.view.base64
        tab.source.setPlainText("Quyền\nHUTECH")
        tab.convert(True)
        tab.reuse.click()
        tab.convert(False)
        self.assertEqual(tab.result.toPlainText(), "Quyền\nHUTECH")
        tab.source.setPlainText("???")
        tab.convert(False)
        self.assertFalse(tab.copy.isEnabled())
        self.assertIn("không hợp lệ", tab.status.text())

    def test_base64_file(self):
        tab = self.view.base64
        encoded = self.src.with_suffix(".b64")
        restored = self.src.with_name("out.png")
        for src, dest, encode in [(self.src, encoded, True), (encoded, restored, False)]:
            with patch.object(QFileDialog, "getOpenFileName", return_value=(str(src), "")), \
                    patch.object(QFileDialog, "getSaveFileName", return_value=(str(dest), "")):
                tab.file(encode)
        self.assertEqual(restored.read_bytes(), self.src.read_bytes())

    def test_lsb_roundtrip(self):
        tab = self.view.lsb
        tab.load(self.src)
        tab.message.setPlainText("Quyền")
        out = self.src.with_name("output.png")
        with patch.object(QFileDialog, "getSaveFileName", return_value=(str(out), "")):
            tab.save.click()
        self.assertEqual(tab.path, out)
        tab.message.clear()
        tab.read.click()
        self.assertEqual(tab.message.toPlainText(), "Quyền")

    def test_lsb_capacity_and_overwrite(self):
        tab = self.view.lsb
        tab.load(self.src)
        tab.message.setPlainText("ế" * 100)
        self.assertFalse(tab.save.isEnabled())
        original = self.src.read_bytes()
        tab.message.setPlainText("Hello")
        with patch.object(QFileDialog, "getSaveFileName", return_value=(str(self.src), "")):
            tab.save.click()
        self.assertIn("đã tồn tại", tab.status.text())
        self.assertEqual(original, self.src.read_bytes())
        tab.load(self.src.with_name("missing.png"))
        self.assertFalse(tab.read.isEnabled())
        self.assertFalse(tab.save.isEnabled())
