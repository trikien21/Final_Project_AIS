from classic.base_cipher import BaseCipher


class VigenereCipher(BaseCipher):
    def __init__(self):
        pass

    def _check_key(self, key: str) -> str:
        if not isinstance(key, str) or not key.isalpha() or not key.isascii():
            raise ValueError("Khóa Vigenère chỉ gồm chữ cái A-Z và không được rỗng.")
        return key.upper()

    def encrypt(self, text: str, key: str) -> str:
        key = self._check_key(key)
        encrypted_text = ""
        key_index = 0
        for char in text:
            if char.isascii() and char.isalpha():
                key_shift = ord(key[key_index % len(key)]) - ord('A')
                if char.isupper():
                    encrypted_text += chr((ord(char) - ord('A') + key_shift) % 26 + ord('A'))
                else:
                    encrypted_text += chr((ord(char) - ord('a') + key_shift) % 26 + ord('a'))
                key_index += 1
            else:
                encrypted_text += char
        return encrypted_text

    def decrypt(self, text: str, key: str) -> str:
        key = self._check_key(key)
        decrypted_text = ""
        key_index = 0
        for char in text:
            if char.isascii() and char.isalpha():
                key_shift = ord(key[key_index % len(key)]) - ord('A')
                if char.isupper():
                    decrypted_text += chr((ord(char) - ord('A') - key_shift) % 26 + ord('A'))
                else:
                    decrypted_text += chr((ord(char) - ord('a') - key_shift) % 26 + ord('a'))
                key_index += 1
            else:
                decrypted_text += char
        return decrypted_text
