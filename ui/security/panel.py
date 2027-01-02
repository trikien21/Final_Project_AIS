from pathlib import Path

from PyQt5 import uic
from PyQt5.QtCore import Qt
from PyQt5.QtWidgets import QHBoxLayout, QLabel, QPushButton, QWidget


class Panel(QWidget):
    def __init__(self, source, title, hint):
        super().__init__()
        uic.loadUi(str(Path(source).with_suffix(".ui")), self)
        self.mainLayout.setContentsMargins(20, 15, 20, 14)
        self.mainLayout.setSpacing(9)
        self.mainLayout.addWidget(QLabel(title, objectName="title"))
        self.mainLayout.addWidget(QLabel(hint, objectName="hint", wordWrap=True))
        self.status = QLabel(wordWrap=True, textFormat=Qt.PlainText)
        self.status.setMinimumHeight(23)
        self.status.setTextInteractionFlags(Qt.TextSelectableByMouse)

    def actions(self, *items):
        row = QHBoxLayout()
        for item in items:
            if item is None:
                row.addStretch()
            else:
                row.addWidget(item)
        self.mainLayout.addLayout(row)

    def notice(self, text="", error=False):
        self.status.setStyleSheet("color: #a43324" if error else "color: #006d60")
        self.status.setText(text)

    def failure(self, exc):
        self.notice("Tệp đã tồn tại. Hãy chọn tên mới." if isinstance(exc, FileExistsError)
                    else str(exc), True)


def button(text, callback, primary=False):
    widget = QPushButton(text, objectName="primary" if primary else "action")
    widget.setCursor(Qt.PointingHandCursor)
    widget.clicked.connect(callback)
    return widget
