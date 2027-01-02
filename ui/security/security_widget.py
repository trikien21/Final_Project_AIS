"""Công cụ cục bộ và trạng thái của phiên chat hiện tại."""

from pathlib import Path

from PyQt5 import uic
from PyQt5.QtWidgets import QTabWidget, QWidget

from .base64_tab import Base64Tab
from .lsb_tab import LsbTab
from .tls_tab import TlsTab


class SecurityWidget(QWidget):
    def __init__(self, chat=None, parent=None):
        super().__init__(parent)
        uic.loadUi(str(Path(__file__).with_suffix(".ui")), self)
        self.mainLayout.setContentsMargins(0, 0, 0, 0)
        self.tabs = QTabWidget()
        self.mainLayout.addWidget(self.tabs)
        self.tls = TlsTab(chat)
        self.lsb = LsbTab()
        self.base64 = Base64Tab()
        self.tabs.addTab(self.tls, "Kết nối TLS")
        self.tabs.addTab(self.lsb, "Giấu tin PNG")
        self.tabs.addTab(self.base64, "Base64")
        self.setStyleSheet("""
            QWidget { color: #17344c; font: 10pt "Segoe UI"; }
            QTabWidget::pane { border: 1px solid #ccdbe3; background: white; }
            QTabBar::tab { background: #e8eff3; padding: 8px 20px; margin-right: 3px; }
            QTabBar::tab:selected { background: #153852; color: white; }
            QWidget#TlsTab, QWidget#LsbTab, QWidget#Base64Tab { background: white; }
            QLabel#title { font-size: 15pt; font-weight: 600; }
            QLabel#hint { color: #496174; }
            QLabel#value { font-weight: 600; }
            QPlainTextEdit, QLabel#preview {
                border: 1px solid #bacdd8; border-radius: 5px;
                background: #f6f9fb; padding: 7px;
            }
            QPlainTextEdit:focus { border-color: #087767; }
            QPushButton { background: #e6eff4; border: 1px solid #c9dae5;
                border-radius: 5px; padding: 6px 13px; font-weight: 600; }
            QPushButton:hover { background: #d6e7ef; }
            QPushButton#primary { background: #006d60; color: white; border-color: #006d60; }
            QPushButton#primary:hover { background: #00564c; }
            QPushButton:disabled, QPushButton#primary:disabled {
                background: #edf2f4; color: #728390; border-color: #e0e8eb; }
        """)
