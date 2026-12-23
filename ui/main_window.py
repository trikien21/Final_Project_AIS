from pathlib import Path

from PyQt5 import uic
from PyQt5.QtWidgets import QMainWindow

from ui.asymmetric.ecc_tab import EccTab
from ui.asymmetric.rsa_tab import RsaTab
from ui.classic.transposition_tab import TranspositionTab
from ui.messenger.chat_widget import ChatWidget


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        uic.loadUi(str(Path(__file__).with_name("main_window.ui")), self)
        self.chat = ChatWidget()
        self.chatLayout.addWidget(self.chat)

        self.transposition_tab = TranspositionTab()
        self.transpositionLayout.addWidget(self.transposition_tab)

        self.rsa_tab = RsaTab()
        self.rsaLayout.addWidget(self.rsa_tab)

        self.ecc_tab = EccTab()
        self.eccLayout.addWidget(self.ecc_tab)

    def set_username(self, username: str) -> None:
        self.setWindowTitle(f"Kênh truyền thông an toàn - {username}")
        self.chat.start(username)

    def closeEvent(self, event) -> None:
        self.chat.shutdown()
        super().closeEvent(event)