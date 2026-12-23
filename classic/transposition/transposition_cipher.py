import math
from classic.base_cipher import BaseCipher


class TranspositionCipher(BaseCipher):
    def __init__(self):
        pass

    def encrypt(self, text: str, key: int) -> str:
        key = int(key)
        if key < 1:
            raise ValueError("Khóa (số cột) của Transposition phải >= 1.")
        encrypted_text = ""
        for col in range(key):
            pointer = col
            while pointer < len(text):
                encrypted_text += text[pointer]
                pointer += key
        return encrypted_text

    def decrypt(self, text: str, key: int) -> str:
        key = int(key)
        if key < 1:
            raise ValueError("Khóa (số cột) của Transposition phải >= 1.")
        if not text:
            return ""

        num_of_columns = math.ceil(len(text) / key)
        num_of_rows = key
        num_of_shaded_boxes = (num_of_columns * num_of_rows) - len(text)

        decrypted_text = [''] * num_of_columns
        row, col = 0, 0
        for symbol in text:
            decrypted_text[col] += symbol
            col += 1
            if col == num_of_columns or (
                col == num_of_columns - 1 and row >= num_of_rows - num_of_shaded_boxes
            ):
                col = 0
                row += 1
        return ''.join(decrypted_text)
