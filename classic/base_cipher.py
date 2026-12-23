from abc import ABC, abstractmethod
import re

class BaseCipher(ABC):
    @abstractmethod
    def encrypt(self, text: str, key: int | str) -> str:
        pass

    @abstractmethod
    def decrypt(self, text: str, key: int | str) -> str:
        pass
    
def integer(value):
    if type(value) is int or (isinstance(value, str)
                              and re.fullmatch(r'[+-]?[0-9]{1,12}', value)):
        return int(value)
    raise ValueError("Key have to Integer.")

def letters(value):
    if not isinstance(value, str) or not re.fullmatch('[A-Za-z]+', value):
        raise ValueError("Key are A-Z")
    return value.upper()

def shift_char(char, step):
    if 'a' <= char <= 'z':
        start = ord('a')
    elif 'A' <= char <= 'Z':
        start = ord('A')
    else:
        return char
    return chr(start + (ord(char) - start + step) % 26)
