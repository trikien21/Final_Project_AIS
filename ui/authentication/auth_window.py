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

from PyQt5.QtCore import Qt, pyqtSignal
from PyQt5.QtWidgets import (
    QApplication,
    QFormLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QTabWidget,
    QVBoxLayout,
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
        self.setWindowTitle("Xác thực người dùng – Kênh truyền thông an toàn")
        self.resize(400, 260)

        root_layout = QVBoxLayout(self)
        title = QLabel("ĐĂNG NHẬP / ĐĂNG KÝ")
        title.setAlignment(Qt.AlignCenter)
        title.setStyleSheet("font-size: 16px; font-weight: bold; margin: 6px 0;")
        root_layout.addWidget(title)

        self.tabs = QTabWidget()
        self.tabs.addTab(self._build_login_tab(), "Đăng nhập")
        self.tabs.addTab(self._build_register_tab(), "Đăng ký")
        root_layout.addWidget(self.tabs)

    def _build_login_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        form = QFormLayout()

        self.login_username = QLineEdit()
        self.login_username.setPlaceholderText("Nhập tên đăng nhập")
        self.login_password = QLineEdit()
        self.login_password.setPlaceholderText("Nhập mật khẩu")
        self.login_password.setEchoMode(QLineEdit.Password)

        form.addRow("Tên đăng nhập:", self.login_username)
        form.addRow("Mật khẩu:", self.login_password)
        layout.addLayout(form)

        self.login_btn = QPushButton("Đăng nhập")
        self.login_btn.clicked.connect(self._handle_login)
        self.login_password.returnPressed.connect(self._handle_login)
        layout.addWidget(self.login_btn)
        return tab

    def _build_register_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        form = QFormLayout()

        self.reg_username = QLineEdit()
        self.reg_username.setPlaceholderText("Tối thiểu 3 ký tự")
        self.reg_password = QLineEdit()
        self.reg_password.setPlaceholderText("Tối thiểu 6 ký tự")
        self.reg_password.setEchoMode(QLineEdit.Password)
        self.reg_confirm = QLineEdit()
        self.reg_confirm.setPlaceholderText("Nhập lại mật khẩu")
        self.reg_confirm.setEchoMode(QLineEdit.Password)

        form.addRow("Tên đăng nhập:", self.reg_username)
        form.addRow("Mật khẩu:", self.reg_password)
        form.addRow("Xác nhận:", self.reg_confirm)
        layout.addLayout(form)

        self.reg_btn = QPushButton("Tạo tài khoản")
        self.reg_btn.clicked.connect(self._handle_register)
        self.reg_confirm.returnPressed.connect(self._handle_register)
        layout.addWidget(self.reg_btn)
        return tab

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
