"""Giao diện Đăng nhập / Đăng ký bằng PyQt5 cho phần Xác thực người dùng.

Tích hợp với `main.py` / `ui/main_window.py` của Dương thông qua signal:
    auth_window.authenticated.connect(on_login_success)
Trong đó `on_login_success(username: str)` nhận tên người dùng đã xác thực.
"""

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from PyQt5 import uic
from PyQt5.QtCore import pyqtSignal
from PyQt5.QtWidgets import (
    QApplication,
    QMessageBox,
    QWidget,
)

from auth.auth_service import AuthService


class AuthWindow(QWidget):
    """Cửa sổ Đăng nhập / Đăng ký người dùng (PyQt5)."""

    authenticated = pyqtSignal(str)

    def __init__(
        self,
        auth_service: AuthService | None = None,
        parent: QWidget | None = None,
    ):
        super().__init__(parent)
        self.auth_service = auth_service or AuthService()
        self._init_ui()

    def _init_ui(self) -> None:
        uic.loadUi(str(Path(__file__).with_name("auth_window.ui")), self)

        self.login_btn.clicked.connect(self._handle_login)
        self.login_password.returnPressed.connect(self._handle_login)
        self.reg_btn.clicked.connect(self._handle_register)
        self.reg_confirm.returnPressed.connect(self._handle_register)

    def _handle_login(self) -> None:
        username = self.login_username.text().strip()
        password = self.login_password.text()
        ok, message = self.auth_service.authenticate(username, password)
        if ok:
            self.authenticated.emit(username)
            QMessageBox.information(self, "Thành công", f"{message}\nXin chào, {username}!")
        else:
            QMessageBox.warning(self, "Đăng nhập thất bại", message)

    def _handle_register(self) -> None:
        username = self.reg_username.text().strip()
        password = self.reg_password.text()
        confirm = self.reg_confirm.text()

        if password != confirm:
            QMessageBox.warning(self, "Lỗi", "Mật khẩu xác nhận không khớp.")
            return

        ok, message = self.auth_service.register(username, password)
        if ok:
            QMessageBox.information(self, "Thành công", message)
            self.login_username.setText(username)
            self.login_password.clear()
            self.reg_username.clear()
            self.reg_password.clear()
            self.reg_confirm.clear()
            self.tabs.setCurrentIndex(0)
        else:
            QMessageBox.warning(self, "Đăng ký thất bại", message)


def main() -> None:
    app = QApplication(sys.argv)
    window = AuthWindow()
    window.authenticated.connect(
        lambda user: print(f"[AuthWindow] Đã xác thực thành công: {user}")
    )
    window.show()
    sys.exit(app.exec_())


if __name__ == "__main__":
    main()
