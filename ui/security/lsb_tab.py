from pathlib import Path

from PIL import Image
from PyQt5.QtCore import Qt
from PyQt5.QtGui import QPixmap
from PyQt5.QtWidgets import QFileDialog, QHBoxLayout, QLabel, QPlainTextEdit

from security import lsb_service as lsb
from .panel import Panel, button


class LsbTab(Panel):
    def __init__(self):
        super().__init__(__file__, "Giấu và đọc tin trong ảnh PNG",
                         "Dùng ảnh PNG tĩnh RGB hoặc RGBA. Giữ nguyên tệp khi gửi để bảo toàn các bit đã giấu.")
        self.path = None
        self.capacity = 0
        self.name = QLabel("Chưa chọn ảnh", textFormat=Qt.PlainText)
        self.count = QLabel()
        self.actions(button("Chọn ảnh…", self.choose), self.name, None, self.count)
        row = QHBoxLayout()
        self.preview = QLabel("PNG", objectName="preview", alignment=Qt.AlignCenter)
        self.preview.setFixedSize(202, 148)
        row.addWidget(self.preview)
        self.message = QPlainTextEdit(placeholderText="Nhập tin cần giấu hoặc bấm Trích xuất để đọc tin…")
        self.message.textChanged.connect(self.measure)
        row.addWidget(self.message, 1)
        self.mainLayout.addLayout(row, 1)
        self.save = button("Giấu tin và lưu…", self.encode, True)
        self.read = button("Trích xuất", self.decode)
        self.actions(self.save, self.read, None, button("Xóa nội dung", self.message.clear))
        self.mainLayout.addWidget(self.status)
        self.measure()

    def choose(self):
        path, _ = QFileDialog.getOpenFileName(self, "Chọn ảnh", "", "PNG (*.png)")
        if path:
            self.load(Path(path))

    def load(self, path):
        try:
            capacity = lsb.capacity_bytes(path)
            pixmap = QPixmap(str(path))
            if pixmap.isNull():
                raise ValueError("Không thể hiển thị ảnh PNG này.")
        except (ValueError, OSError, Image.DecompressionBombError) as exc:
            self.path, self.capacity = None, 0
            self.name.setText("Chưa chọn ảnh")
            self.name.setToolTip("")
            self.preview.setText("PNG")
            self.measure()
            self.failure(exc)
            return
        self.path, self.capacity = path, capacity
        self.name.setText(self.name.fontMetrics().elidedText(path.name, Qt.ElideMiddle, 245))
        self.name.setToolTip(str(path))
        self.preview.setPixmap(pixmap.scaled(184, 130, Qt.KeepAspectRatio, Qt.SmoothTransformation))
        self.measure()

    def measure(self):
        used = len(self.message.toPlainText().encode("utf-8"))
        self.count.setText(f"{used} / {self.capacity} byte UTF-8")
        self.save.setEnabled(0 < used <= self.capacity)
        self.read.setEnabled(self.path is not None and self.capacity > 0)
        if self.path and not self.capacity:
            self.notice("Ảnh quá nhỏ để chứa tin.", True)
        elif self.path and used > self.capacity:
            self.notice("Nội dung vượt dung lượng ảnh. Hãy rút ngắn tin hoặc chọn ảnh lớn hơn.", True)
        else:
            self.notice()

    def encode(self):
        path, _ = QFileDialog.getSaveFileName(
            self, "Lưu ảnh mới", str(self.path.with_name(self.path.stem + "_lsb.png")),
            "PNG (*.png)", options=QFileDialog.DontConfirmOverwrite)
        if path:
            try:
                dest = lsb.encode_image(self.path, self.message.toPlainText(), path)
                self.load(dest)
                if self.path == dest:
                    self.notice("Đã lưu và chọn ảnh mới. Bạn có thể trích xuất lại hoặc gửi tệp trong Chat.")
            except (OSError, ValueError, Image.DecompressionBombError) as exc:
                self.failure(exc)

    def decode(self):
        try:
            self.message.setPlainText(lsb.decode_image(self.path))
            self.notice("Đã đọc thông điệp. CRC32 khớp.")
        except (OSError, ValueError, Image.DecompressionBombError) as exc:
            self.failure(exc)
