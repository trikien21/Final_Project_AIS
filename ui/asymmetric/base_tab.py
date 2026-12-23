"""Phần xử lý chung cho tab RSA và ECC: khóa, tệp, mã hóa, giải mã, ký, xác minh."""

import base64
import binascii
import time
from pathlib import Path

from PyQt5 import uic
from PyQt5.QtCore import QObject, QRunnable, Qt, QThreadPool, pyqtSignal
from PyQt5.QtGui import QFontDatabase
from PyQt5.QtWidgets import QApplication, QFileDialog, QMessageBox, QWidget


class _Signals(QObject):
    done = pyqtSignal(object)
    failed = pyqtSignal(str)


class _Task(QRunnable):
    """Chạy hàm nặng (sinh khóa) ở luồng nền để giao diện không bị treo."""

    def __init__(self, func):
        super().__init__()
        self.func = func
        self.signals = _Signals()

    def run(self):
        try:
            result = self.func()
        except Exception as exc:  # đưa lỗi về luồng giao diện
            self.signals.failed.emit(str(exc))
        else:
            self.signals.done.emit(result)


class AsymmetricTab(QWidget):
    """Lớp cha; lớp con khai báo UI_FILE, PARAMS và các thao tác mật mã."""

    UI_FILE = ""
    PARAMS: tuple = ()
    NAME = ""

    def __init__(self, parent=None):
        super().__init__(parent)
        uic.loadUi(str(Path(__file__).with_name(self.UI_FILE)), self)
        self.private_key = None
        self.public_key = None
        self._task = None

        for value in self.PARAMS:
            self.cmbParam.addItem(str(value), value)

        mono = QFontDatabase.systemFont(QFontDatabase.FixedFont)
        for box in (self.txtPublicKey, self.txtPrivateKey, self.txtCipher, self.txtSignature):
            box.setFont(mono)

        self.btnGenerate.clicked.connect(self.generate_keys)
        self.btnLoadPublic.clicked.connect(self.load_public)
        self.btnLoadPrivate.clicked.connect(self.load_private)
        self.btnSavePublic.clicked.connect(self.save_public)
        self.btnSavePrivate.clicked.connect(self.save_private)
        self.btnEncrypt.clicked.connect(lambda: self._safe(self.encrypt))
        self.btnDecrypt.clicked.connect(lambda: self._safe(self.decrypt))
        self.btnSign.clicked.connect(lambda: self._safe(self.sign))
        self.btnVerify.clicked.connect(lambda: self._safe(self.verify))

    # ----- Lớp con cài đặt -----
    def do_generate(self, param):
        raise NotImplementedError

    def do_load_private(self, pem: str):
        """Trả về (khóa riêng, khóa công khai)."""
        raise NotImplementedError

    def do_load_public(self, pem: str):
        raise NotImplementedError

    def to_pem(self, key) -> str:
        raise NotImplementedError

    def service(self):
        """Đối tượng có encrypt, decrypt, sign, verify."""
        raise NotImplementedError

    # ----- Tiện ích -----
    def _status(self, message: str):
        self.lblStatus.setText(message)

    def _error(self, message: str):
        self._status(f"Lỗi: {message}")
        QMessageBox.warning(self, "Lỗi", message)

    def _safe(self, action):
        try:
            action()
        except Exception as exc:
            self._error(str(exc))

    def _require(self, key, label: str):
        if key is None:
            raise ValueError(f"Chưa có {label}. Hãy sinh khóa hoặc tải khóa từ tệp.")
        return key

    def _read_base64(self, box, label: str) -> bytes:
        text = "".join(box.toPlainText().split())
        if not text:
            raise ValueError(f"Ô {label} đang trống.")
        try:
            return base64.b64decode(text, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError(f"{label} không phải Base64 hợp lệ.") from exc

    def _message(self) -> bytes:
        return self.txtPlain.toPlainText().encode("utf-8")

    def _show_keys(self):
        self.txtPrivateKey.setPlainText(self.to_pem(self.private_key) if self.private_key else "")
        self.txtPublicKey.setPlainText(self.to_pem(self.public_key) if self.public_key else "")

    # ----- Khóa -----
    def _set_busy(self, busy: bool):
        for button in (self.btnGenerate, self.btnLoadPublic, self.btnLoadPrivate):
            button.setEnabled(not busy)
        if busy:
            QApplication.setOverrideCursor(Qt.BusyCursor)
        else:
            QApplication.restoreOverrideCursor()

    def generate_keys(self):
        param = self.cmbParam.currentData()
        start = time.perf_counter()
        self._set_busy(True)
        self._status(f"Đang sinh khóa {self.NAME} {param} ...")

        def done(keys):
            self._set_busy(False)
            self.private_key, self.public_key = keys
            self._show_keys()
            elapsed = (time.perf_counter() - start) * 1000
            self._status(f"Đã sinh khóa {self.NAME} {param} trong {elapsed:.1f} ms.")

        def failed(message):
            self._set_busy(False)
            self._error(message)

        self._task = _Task(lambda: self.do_generate(param))
        self._task.signals.done.connect(done)
        self._task.signals.failed.connect(failed)
        QThreadPool.globalInstance().start(self._task)

    def _read_key_file(self, title: str):
        path, _ = QFileDialog.getOpenFileName(self, title, "", "PEM (*.pem);;Tất cả (*)")
        return Path(path).read_text(encoding="utf-8") if path else None

    def load_private(self):
        def action():
            pem = self._read_key_file("Tải khóa riêng")
            if pem is None:
                return
            self.private_key, self.public_key = self.do_load_private(pem)
            self._show_keys()
            self._status("Đã tải khóa riêng (khóa công khai được suy ra từ khóa riêng).")

        self._safe(action)

    def load_public(self):
        def action():
            pem = self._read_key_file("Tải khóa công khai")
            if pem is None:
                return
            public_key = self.do_load_public(pem)
            # Khóa riêng đang giữ không cùng cặp thì bỏ đi để tránh nhầm lẫn
            if self.private_key and self.to_pem(self.private_key.public_key()) != self.to_pem(public_key):
                self.private_key = None
            self.public_key = public_key
            self._show_keys()
            self._status("Đã tải khóa công khai.")

        self._safe(action)

    def _save_key(self, key, label: str, default_name: str):
        def action():
            pem = self.to_pem(self._require(key, label))
            path, _ = QFileDialog.getSaveFileName(self, f"Lưu {label}", default_name, "PEM (*.pem)")
            if path:
                Path(path).write_text(pem, encoding="utf-8")
                self._status(f"Đã lưu {label}: {path}")

        self._safe(action)

    def save_public(self):
        self._save_key(self.public_key, "khóa công khai", f"{self.NAME.lower()}_public.pem")

    def save_private(self):
        self._save_key(self.private_key, "khóa riêng", f"{self.NAME.lower()}_private.pem")

    # ----- Mật mã -----
    def encrypt(self):
        public_key = self._require(self.public_key, "khóa công khai")
        cipher = self.service().encrypt(self._message(), public_key)
        self.txtCipher.setPlainText(base64.b64encode(cipher).decode("ascii"))
        self._status("Mã hóa thành công.")

    def decrypt(self):
        private_key = self._require(self.private_key, "khóa riêng")
        data = self.service().decrypt(self._read_base64(self.txtCipher, "Bản mã"), private_key)
        self.txtPlain.setPlainText(data.decode("utf-8"))
        self._status("Giải mã thành công.")

    def sign(self):
        private_key = self._require(self.private_key, "khóa riêng")
        signature = self.service().sign(self._message(), private_key)
        self.txtSignature.setPlainText(base64.b64encode(signature).decode("ascii"))
        self._status("Đã ký thông điệp.")

    def verify(self):
        public_key = self._require(self.public_key, "khóa công khai")
        signature = self._read_base64(self.txtSignature, "Chữ ký")
        if self.service().verify(self._message(), signature, public_key):
            self._status("Chữ ký HỢP LỆ.")
            QMessageBox.information(self, "Xác minh", "Chữ ký hợp lệ.")
        else:
            self._status("Chữ ký KHÔNG HỢP LỆ.")
            QMessageBox.warning(
                self, "Xác minh", "Chữ ký không hợp lệ: thông điệp, chữ ký hoặc khóa không khớp."
            )
