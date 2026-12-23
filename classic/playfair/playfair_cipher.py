from classic.base_cipher import BaseCipher


class PlayFairCipher(BaseCipher):
    def __init__(self):
        self.alphabet = "ABCDEFGHIKLMNOPQRSTUVWXYZ"

    def create_playfair_matrix(self, key: str):
        key = key.upper().replace("J", "I")
        matrix = []
        for letter in key:
            if letter in self.alphabet and letter not in matrix:
                matrix.append(letter)
        if not matrix:
            raise ValueError("Khóa Playfair phải chứa ít nhất một chữ cái A-Z.")
        for letter in self.alphabet:
            if letter not in matrix:
                matrix.append(letter)
        playfair_matrix = [matrix[i:i + 5] for i in range(0, 25, 5)]
        return playfair_matrix

    def find_letter_coords(self, matrix, letter):
        for row in range(len(matrix)):
            for col in range(len(matrix[row])):
                if matrix[row][col] == letter:
                    return row, col
        raise ValueError(f"Ký tự không hợp lệ trong Playfair: {letter}")

    def prepare_text(self, plain_text: str):
        clean = "".join(c for c in plain_text.upper().replace("J", "I") if c in self.alphabet)
        pairs = []
        i = 0
        while i < len(clean):
            first = clean[i]
            if i + 1 < len(clean):
                second = clean[i + 1]
                if first == second:
                    pairs.append(first + ("Q" if first == "X" else "X"))
                    i += 1
                else:
                    pairs.append(first + second)
                    i += 2
            else:
                pairs.append(first + ("Q" if first == "X" else "X"))
                i += 1
        return pairs

    def encrypt(self, text: str, key: str) -> str:
        matrix = self.create_playfair_matrix(key)
        pairs = self.prepare_text(text)
        encrypted_text = ""

        for pair in pairs:
            row1, col1 = self.find_letter_coords(matrix, pair[0])
            row2, col2 = self.find_letter_coords(matrix, pair[1])
            if row1 == row2:
                encrypted_text += matrix[row1][(col1 + 1) % 5] + matrix[row2][(col2 + 1) % 5]
            elif col1 == col2:
                encrypted_text += matrix[(row1 + 1) % 5][col1] + matrix[(row2 + 1) % 5][col2]
            else:
                encrypted_text += matrix[row1][col2] + matrix[row2][col1]
        return encrypted_text

    def decrypt(self, text: str, key: str) -> str:
        matrix = self.create_playfair_matrix(key)
        cipher_text = "".join(c for c in text.upper().replace("J", "I") if c in self.alphabet)
        if len(cipher_text) % 2 != 0:
            raise ValueError("Bản mã Playfair phải có độ dài chẵn.")

        decrypted_text = ""
        for i in range(0, len(cipher_text), 2):
            pair = cipher_text[i:i + 2]
            row1, col1 = self.find_letter_coords(matrix, pair[0])
            row2, col2 = self.find_letter_coords(matrix, pair[1])
            if row1 == row2:
                decrypted_text += matrix[row1][(col1 - 1) % 5] + matrix[row2][(col2 - 1) % 5]
            elif col1 == col2:
                decrypted_text += matrix[(row1 - 1) % 5][col1] + matrix[(row2 - 1) % 5][col2]
            else:
                decrypted_text += matrix[row1][col2] + matrix[row2][col1]
        return decrypted_text
