from PyQt5.QtCore import Qt, QTimer
from PyQt5.QtWidgets import QFormLayout, QLabel

from security.tls_service import connection_info
from .panel import Panel, button


class TlsTab(Panel):
    def __init__(self, chat=None):
        super().__init__(__file__, "Phiên bảo mật của Chat",
                         "Ứng dụng kiểm tra chứng chỉ và tên máy chủ trước khi gửi dữ liệu.")
        self.chat = chat
        self.mainLayout.addWidget(self.status)
        form = QFormLayout()
        form.setVerticalSpacing(12)
        form.setHorizontalSpacing(34)
        self.values = []
        for name in ("Máy chủ", "Phiên bản", "Bộ mã", "Tên và IP trên chứng chỉ", "Hạn dùng (GMT)"):
            field = QLabel("—", objectName="value", textFormat=Qt.PlainText, wordWrap=True)
            field.setTextInteractionFlags(Qt.TextSelectableByMouse)
            form.addRow(name, field)
            self.values.append(field)
        self.mainLayout.addLayout(form)
        self.mainLayout.addStretch()
        self.actions(QLabel("TLS bảo vệ từng kết nối giữa máy khách và máy chủ.",
                            objectName="hint", wordWrap=True), None,
                     button("Làm mới", self.refresh, True))
        self.timer = QTimer(self, interval=1500)
        self.timer.timeout.connect(self.refresh)
        self.refresh()

    def showEvent(self, event):
        super().showEvent(event)
        self.refresh()
        self.timer.start()

    def hideEvent(self, event):
        self.timer.stop()
        super().hideEvent(event)

    def refresh(self):
        client = self.chat.client if self.chat else None
        try:
            if not client or not client.sock or not self.chat.send_button.isEnabled():
                raise ValueError
            info = connection_info(client.sock)
            cert = info["peer_certificate"]
            values = [f"{client.host}:{client.port}", info["version"], info["cipher"],
                      ", ".join(value for _, value in cert["subjectAltName"]),
                      cert["notAfter"].removesuffix(" GMT")]
            self.notice("Đã kết nối  ·  Chứng chỉ máy chủ hợp lệ")
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            values = ["—"] * len(self.values)
            self.notice("Chưa có phiên TLS. Hãy kiểm tra kết nối trong thẻ Chat.", True)
        for field, value in zip(self.values, values):
            field.setText(value)
