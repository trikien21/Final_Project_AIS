from pathlib import Path

from PyQt5 import uic
from PyQt5.QtWidgets import QMainWindow

from ui.messenger.chat_widget import ChatWidget


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        uic.loadUi(str(Path(__file__).with_name("main_window.ui")), self)
        self.chat = ChatWidget()
        self.chatLayout.addWidget(self.chat)

    def set_username(self, username: str) -> None:
        self.setWindowTitle(f"Kênh truyền thông an toàn - {username}")
        self.chat.start(username)

    def closeEvent(self, event) -> None:
        self.chat.shutdown()
        super().closeEvent(event)