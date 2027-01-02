from pathlib import Path

from PyQt5.QtWidgets import QApplication, QFileDialog, QHBoxLayout, QPlainTextEdit

from security import base64_service as codec
from .panel import Panel, button


class Base64Tab(Panel):
    def __init__(self):
        super().__init__(__file__, "Chuyển đổi Base64",
                         "Base64 biểu diễn dữ liệu dưới dạng văn bản. Ai có chuỗi cũng có thể giải mã.")
        row = QHBoxLayout()
        self.source = QPlainTextEdit(placeholderText="Nhập văn bản UTF-8 hoặc chuỗi Base64…")
        self.result = QPlainTextEdit(placeholderText="Kết quả chuyển đổi", readOnly=True)
        row.addWidget(self.source)
        row.addWidget(self.result)
        self.mainLayout.addLayout(row, 1)
        self.copy = button("Sao chép", self.result_to_clipboard)
        self.reuse = button("Dùng kết quả", self.reuse_result)
        self.actions(button("Sang Base64", lambda: self.convert(True), True),
                     button("Về văn bản", lambda: self.convert(False)), None,
                     self.reuse, self.copy, button("Xóa", self.source.clear))
        self.actions(button("Mã hóa tệp…", lambda: self.file(True)),
                     button("Khôi phục tệp…", lambda: self.file(False)), None)
        self.mainLayout.addWidget(self.status)
        self.source.textChanged.connect(self.reset)
        self.reset()

    def reset(self):
        self.result.clear()
        self.reuse.setEnabled(False)
        self.copy.setEnabled(False)
        self.notice()

    def convert(self, encode):
        self.reset()
        try:
            operation = codec.encode_text if encode else codec.decode_text
            text = operation(self.source.toPlainText())
            self.result.setPlainText(text)
            self.copy.setEnabled(bool(text))
            self.reuse.setEnabled(bool(text))
            self.notice(f"Kết quả gồm {len(text.encode('utf-8'))} byte.")
        except ValueError as exc:
            self.failure(exc)

    def reuse_result(self):
        self.source.setPlainText(self.result.toPlainText())

    def result_to_clipboard(self):
        QApplication.clipboard().setText(self.result.toPlainText())
        self.notice("Đã sao chép kết quả.")

    def file(self, encode):
        src, _ = QFileDialog.getOpenFileName(self, "Chọn tệp nguồn")
        if not src:
            return
        name = Path(src).name
        suggested = name + ".b64" if encode else "restored_" + name.removesuffix(".b64")
        dest, _ = QFileDialog.getSaveFileName(self, "Lưu thành tệp mới",
                                              str(Path(src).with_name(suggested)),
                                              options=QFileDialog.DontConfirmOverwrite)
        if dest:
            try:
                operation = codec.encode_file if encode else codec.decode_file
                self.notice(f"Đã lưu {operation(src, dest).name}")
            except (ValueError, OSError) as exc:
                self.failure(exc)
