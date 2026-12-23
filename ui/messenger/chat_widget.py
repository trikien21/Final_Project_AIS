import html
import sys
from pathlib import Path

from PyQt5.QtCore import pyqtSignal
from PyQt5.QtWidgets import (
    QApplication,
    QFileDialog,
    QHBoxLayout,
    QLineEdit,
    QListWidget,
    QPushButton,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from network.client import ChatClient


class ChatWidget(QWidget):
    received = pyqtSignal(dict)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.client = None
        self.files = []

        self.log = QTextBrowser()
        self.log.setOpenLinks(False)
        self.user_list = QListWidget()
        self.user_list.setMaximumWidth(180)
        self.message_input = QLineEdit()
        self.message_input.setPlaceholderText("Nhập tin nhắn...")
        self.send_button = QPushButton("Gửi")
        self.file_button = QPushButton("Gửi tệp")

        top = QHBoxLayout()
        top.addWidget(self.log)
        top.addWidget(self.user_list)
        bottom = QHBoxLayout()
        bottom.addWidget(self.message_input)
        bottom.addWidget(self.send_button)
        bottom.addWidget(self.file_button)
        layout = QVBoxLayout(self)
        layout.addLayout(top)
        layout.addLayout(bottom)

        self.received.connect(self.handle_event)
        self.log.anchorClicked.connect(self.download_file)
        self.send_button.clicked.connect(self.send_message)
        self.message_input.returnPressed.connect(self.send_message)
        self.file_button.clicked.connect(self.send_file)
        self.set_connected(False)

    def write(self, text: str, link: str = "") -> None:
        self.log.append(f'<span style="white-space: pre-wrap;">{html.escape(text)}</span>{link}')

    def download_file(self, url) -> None:
        filename, data = self.files[int(url.toString().split(":")[1])]
        path, _ = QFileDialog.getSaveFileName(self, "Lưu tệp", filename)
        if not path:
            return
        try:
            Path(path).write_bytes(data)
        except OSError as e:
            self.write(f"Không lưu được tệp: {e}")
            return
        self.write(f"Đã lưu tệp: {path}")

    def set_connected(self, connected: bool) -> None:
        for widget in (self.message_input, self.send_button, self.file_button):
            widget.setEnabled(connected)

    def start(self, username: str) -> None:
        self.client = ChatClient(username, self.received.emit)
        try:
            self.client.connect()
        except (OSError, ValueError, KeyError) as e:
            self.write(f"Không kết nối được server: {e}")
            return
        self.set_connected(True)
        self.write(f"Đã kết nối với tên {username}")
        self.refresh_users()

    def refresh_users(self) -> None:
        self.user_list.clear()
        self.user_list.addItems(self.client.peers.keys())

    def send_message(self) -> None:
        message = self.message_input.text().strip()
        if not message:
            return
        try:
            self.client.send_message(message)
        except (OSError, ValueError) as e:
            self.write(f"Gửi thất bại: {e}")
            return
        self.write(f"Bạn: {message}")
        self.message_input.clear()

    def send_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Chọn tệp")
        if not path:
            return
        try:
            self.client.send_file(path)
        except (OSError, ValueError) as e:
            self.write(f"Gửi tệp thất bại: {e}")
            return
        self.write(f"Bạn đã gửi tệp: {Path(path).name}")

    def handle_event(self, event: dict) -> None:
        kind = event["type"]
        if kind in ("chat_message", "file"):
            if not event["ok"]:
                self.write(f"{event['sender']}: {event['warning']}")
            elif kind == "file":
                link = f' <a href="download:{len(self.files)}">Tải về</a>'
                self.files.append((event["filename"], event["data"]))
                self.write(f"{event['sender']} đã gửi tệp: {event['filename']}", link)
            else:
                self.write(f"{event['sender']}: {event['message']}")
        elif kind == "peer_joined":
            self.write(f"{event['username']} đã tham gia")
            self.refresh_users()
        elif kind == "peer_left":
            self.write(f"{event['username']} đã rời")
            self.refresh_users()
        elif kind == "warning":
            self.write(event["warning"])
        elif kind == "disconnected":
            self.set_connected(False)
            self.user_list.clear()
            self.write("Mất kết nối với server")

    def shutdown(self) -> None:
        if self.client:
            self.client.on_event = lambda event: None
            self.client.close()


if __name__ == "__main__":
    app = QApplication(sys.argv)
    widget = ChatWidget()
    widget.setWindowTitle(f"Chat - {sys.argv[1]}")
    widget.resize(700, 450)
    widget.show()
    widget.start(sys.argv[1])
    app.aboutToQuit.connect(widget.shutdown)
    sys.exit(app.exec_())