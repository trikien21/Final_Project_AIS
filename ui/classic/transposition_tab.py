import hashlib
import random
import sys
import ecdsa
import requests
from PyQt5.QtWidgets import QApplication, QWidget, QMessageBox, QFileDialog

from classic.transposition import TranspositionCipher
from ui.classic.transposition_ui import Ui_TranspositionWidget


class TranspositionTab(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.ui = Ui_TranspositionWidget()
        self.ui.setupUi(self)

        self.api_base = "http://127.0.0.1:5000/api/transposition"
        self.local_cipher = TranspositionCipher()
        self.signing_key = None
        self.verifying_key = None

        # Kết nối các nút bấm theo phong cách Lab 3
        self.ui.btn_gen_key.clicked.connect(self.generate_key)
        self.ui.btn_load_key.clicked.connect(self.load_key)
        self.ui.btn_save_key.clicked.connect(self.save_key)

        self.ui.btn_encrypt.clicked.connect(self.call_api_encrypt)
        self.ui.btn_decrypt.clicked.connect(self.call_api_decrypt)

        self.ui.btn_gen_sign_keys.clicked.connect(self.generate_sign_keys)
        self.ui.btn_save_sign_keys.clicked.connect(self.save_sign_keys)
        self.ui.btn_load_priv_key.clicked.connect(self.load_private_key)
        self.ui.btn_load_pub_key.clicked.connect(self.load_public_key)
        self.ui.btn_sign.clicked.connect(self.sign_message)
        self.ui.btn_verify.clicked.connect(self.verify_signature)

    def show_message(self, text, is_error=False):
        msg = QMessageBox(self)
        msg.setIcon(QMessageBox.Warning if is_error else QMessageBox.Information)
        msg.setText(text)
        msg.exec_()

    # ==================== KHÓA TRANSPOSITION ====================
    def generate_key(self):
        plain = self.ui.txt_plain_text.toPlainText()
        max_col = max(3, min(12, len(plain) - 1)) if len(plain) > 3 else 8
        key = random.randint(2, max_col)
        self.ui.txt_key.setText(str(key))
        self.show_message(f"Generated Transposition Key: {key}")

    def save_key(self):
        key_text = self.ui.txt_key.text().strip()
        if not key_text.isdigit() or int(key_text) < 1:
            self.show_message("Key phải là số nguyên >= 1.", is_error=True)
            return
        file_path, _ = QFileDialog.getSaveFileName(self, "Save Key", "transposition_key.txt", "Text Files (*.txt)")
        if file_path:
            with open(file_path, "w", encoding="utf-8") as f:
                f.write(key_text)
            self.show_message("Key saved successfully.")

    def load_key(self):
        file_path, _ = QFileDialog.getOpenFileName(self, "Load Key", "", "Text Files (*.txt)")
        if file_path:
            with open(file_path, "r", encoding="utf-8") as f:
                key_text = f.read().strip()
            if not key_text.isdigit() or int(key_text) < 1:
                self.show_message("Tệp khóa không hợp lệ.", is_error=True)
                return
            self.ui.txt_key.setText(key_text)
            self.show_message("Key loaded successfully.")

    # ==================== MÃ HÓA & GIẢI MÃ ====================
    def call_api_encrypt(self):
        plain_text = self.ui.txt_plain_text.toPlainText()
        key = self.ui.txt_key.text().strip()
        if not plain_text or not key:
            self.show_message("Vui lòng nhập Plain Text và Key.", is_error=True)
            return

        payload = {"plain_text": plain_text, "key": key}
        try:
            response = requests.post(f"{self.api_base}/encrypt", json=payload, timeout=3)
            if response.status_code == 200:
                data = response.json()
                self.ui.txt_cipher_text.setText(data["encrypted_text"])
                self.show_message("Encrypted Successfully (via Flask API)")
            else:
                self.show_message(f"API Error: {response.text}", is_error=True)
        except requests.exceptions.RequestException:
            # Fallback xử lý nội bộ nếu Flask server chưa được bật
            try:
                encrypted = self.local_cipher.encrypt(plain_text, int(key))
                self.ui.txt_cipher_text.setText(encrypted)
                self.show_message("Encrypted Successfully (Offline mode)")
            except ValueError as err:
                self.show_message(str(err), is_error=True)

    def call_api_decrypt(self):
        cipher_text = self.ui.txt_cipher_text.toPlainText()
        key = self.ui.txt_key.text().strip()
        if not cipher_text or not key:
            self.show_message("Vui lòng nhập Cipher Text và Key.", is_error=True)
            return

        payload = {"cipher_text": cipher_text, "key": key}
        try:
            response = requests.post(f"{self.api_base}/decrypt", json=payload, timeout=3)
            if response.status_code == 200:
                data = response.json()
                self.ui.txt_plain_text.setText(data["decrypted_text"])
                self.show_message("Decrypted Successfully (via Flask API)")
            else:
                self.show_message(f"API Error: {response.text}", is_error=True)
        except requests.exceptions.RequestException:
            try:
                decrypted = self.local_cipher.decrypt(cipher_text, int(key))
                self.ui.txt_plain_text.setText(decrypted)
                self.show_message("Decrypted Successfully (Offline mode)")
            except ValueError as err:
                self.show_message(str(err), is_error=True)

    # ==================== KÝ & XÁC MINH (ECDSA GIỐNG LAB 3) ====================
    def _build_sign_data(self) -> bytes:
        key = self.ui.txt_key.text().strip()
        cipher_text = self.ui.txt_cipher_text.toPlainText()
        return f"{key}:{cipher_text}".encode("utf-8")

    def generate_sign_keys(self):
        self.signing_key = ecdsa.SigningKey.generate(curve=ecdsa.NIST256p)
        self.verifying_key = self.signing_key.get_verifying_key()
        self.show_message("Generated ECDSA Signing & Verifying Keys Successfully.")

    def save_sign_keys(self):
        if not self.signing_key or not self.verifying_key:
            self.show_message("Hãy nhấn Generate Sign Keys trước.", is_error=True)
            return
        folder = QFileDialog.getExistingDirectory(self, "Chọn thư mục lưu cặp khóa PEM")
        if folder:
            with open(f"{folder}/transposition_privateKey.pem", "wb") as p:
                p.write(self.signing_key.to_pem())
            with open(f"{folder}/transposition_publicKey.pem", "wb") as p:
                p.write(self.verifying_key.to_pem())
            self.show_message("Saved privateKey.pem and publicKey.pem successfully.")

    def load_private_key(self):
        file_path, _ = QFileDialog.getOpenFileName(self, "Load Private Key", "", "PEM Files (*.pem)")
        if file_path:
            try:
                with open(file_path, "rb") as p:
                    self.signing_key = ecdsa.SigningKey.from_pem(p.read())
                    self.verifying_key = self.signing_key.get_verifying_key()
                self.show_message("Private Key loaded successfully.")
            except Exception as err:
                self.show_message(f"Lỗi đọc khóa riêng: {err}", is_error=True)

    def load_public_key(self):
        file_path, _ = QFileDialog.getOpenFileName(self, "Load Public Key", "", "PEM Files (*.pem)")
        if file_path:
            try:
                with open(file_path, "rb") as p:
                    self.verifying_key = ecdsa.VerifyingKey.from_pem(p.read())
                self.show_message("Public Key loaded successfully.")
            except Exception as err:
                self.show_message(f"Lỗi đọc khóa công khai: {err}", is_error=True)

    def sign_message(self):
        if not self.signing_key:
            self.show_message("Chưa có Private Key. Hãy Generate hoặc Load Private Key.", is_error=True)
            return
        if not self.ui.txt_cipher_text.toPlainText():
            self.show_message("Chưa có Cipher Text để ký.", is_error=True)
            return
        signature = self.signing_key.sign(self._build_sign_data(), hashfunc=hashlib.sha256)
        self.ui.txt_sign.setText(signature.hex())
        self.show_message("Signed Successfully")

    def verify_signature(self):
        if not self.verifying_key:
            self.show_message("Chưa có Public Key để xác minh.", is_error=True)
            return
        try:
            sig_bytes = bytes.fromhex(self.ui.txt_sign.toPlainText().strip())
            is_valid = self.verifying_key.verify(sig_bytes, self._build_sign_data(), hashfunc=hashlib.sha256)
            if is_valid:
                self.show_message("Verified Successfully")
            else:
                self.show_message("Verified Fail", is_error=True)
        except (ecdsa.BadSignatureError, ValueError):
            self.show_message("Verified Fail", is_error=True)


if __name__ == "__main__":
    app = QApplication(sys.argv)
    window = TranspositionTab()
    window.show()
    sys.exit(app.exec_())
