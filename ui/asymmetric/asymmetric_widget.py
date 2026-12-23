"""Widget gộp tab RSA và ECC để cửa sổ chính nhúng vào.

Chạy thử riêng từ thư mục gốc dự án:  python -m ui.asymmetric.asymmetric_widget
"""

import sys

from PyQt5.QtWidgets import QApplication, QTabWidget, QVBoxLayout, QWidget

from .ecc_tab import EccTab
from .rsa_tab import RsaTab


class AsymmetricWidget(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.tabs = QTabWidget()
        self.rsa_tab = RsaTab()
        self.ecc_tab = EccTab()
        self.tabs.addTab(self.rsa_tab, "RSA")
        self.tabs.addTab(self.ecc_tab, "ECC")
        QVBoxLayout(self).addWidget(self.tabs)


def main():
    app = QApplication(sys.argv)
    window = AsymmetricWidget()
    window.setWindowTitle("Mật mã khóa công khai - RSA & ECC")
    window.resize(980, 760)
    window.show()
    sys.exit(app.exec_())


if __name__ == "__main__":
    main()
