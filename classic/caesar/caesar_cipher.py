from classic.base_cipher import BaseCipher
from .alphabet import ALPHABET

class CaesarCipher(BaseCipher):
    def __init__(self):
        self.alphabet = ALPHABET
    
    def encrypt(self, text:str, key: int) -> str:
        key = int(key)
        alphabet_len= len(self.alphabet)
        encrypted_text= []
        for letter in text: 
            if letter.upper() in self.alphabet:
                letter_index = self.alphabet.index(letter.upper())
                output_index = (letter_index + key) % alphabet_len
                output_letter = self.alphabet[output_index]
                if letter.isupper():
                    encrypted_text.append(output_letter)
                else:
                    encrypted_text.append(output_letter.lower())
            else:
                encrypted_text.append(letter)
        return "".join(encrypted_text)
    
    def decrypt(self, text: str, key: int) -> str:
        return self.encrypt(text, -int(key))