from classic.caesar import CaesarCipher
from classic.vigenere import VigenereCipher

ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"

# Tần suất xuất hiện chuẩn của chữ cái tiếng Anh (A-Z)
ENGLISH_FREQ = {
    'A': 0.08167, 'B': 0.01492, 'C': 0.02782, 'D': 0.04253, 'E': 0.12702,
    'F': 0.02228, 'G': 0.02015, 'H': 0.06094, 'I': 0.06966, 'J': 0.00153,
    'K': 0.00772, 'L': 0.04025, 'M': 0.02406, 'N': 0.06749, 'O': 0.07507,
    'P': 0.01929, 'Q': 0.00095, 'R': 0.05987, 'S': 0.06327, 'T': 0.09056,
    'U': 0.02758, 'V': 0.00978, 'W': 0.02360, 'X': 0.00150, 'Y': 0.01974,
    'Z': 0.00074,
}


def count_letters(text: str):
    counts = {}
    total = 0
    for char in text:
        if char.isascii() and char.isalpha():
            c = char.upper()
            counts[c] = counts.get(c, 0) + 1
            total += 1
    return counts, total


def chi_squared_score(text: str) -> float:
    counts, total = count_letters(text)
    if total == 0:
        return float('inf')
    score = 0.0
    for char in ALPHABET:
        observed = counts.get(char, 0)
        expected = total * ENGLISH_FREQ[char]
        score += ((observed - expected) ** 2) / expected
    return score


class CaesarCracker:
    def __init__(self):
        self.cipher = CaesarCipher()

    def crack(self, cipher_text: str):
        if not cipher_text:
            raise ValueError("Bản mã không được rỗng.")

        candidates = []
        best_key = 0
        best_plain = ""
        best_score = float('inf')

        for key in range(26):
            plain = self.cipher.decrypt(cipher_text, key)
            score = chi_squared_score(plain)
            candidates.append((key, plain, score))
            if score < best_score:
                best_score = score
                best_key = key
                best_plain = plain

        return {
            "best_key": best_key,
            "best_plaintext": best_plain,
            "all_candidates": candidates,
        }


class VigenereCracker:
    def __init__(self):
        self.caesar = CaesarCipher()
        self.vigenere = VigenereCipher()

    def index_of_coincidence(self, text: str) -> float:
        counts, total = count_letters(text)
        if total <= 1:
            return 0.0
        numerator = sum(c * (c - 1) for c in counts.values())
        return numerator / (total * (total - 1))

    def find_key_length(self, clean_text: str, max_key_len: int = 20):
        limit = min(max_key_len, max(1, len(clean_text) // 4))
        ic_scores = []

        for k in range(1, limit + 1):
            total_ic = 0.0
            for i in range(k):
                column = clean_text[i::k]
                total_ic += self.index_of_coincidence(column)
            ic_scores.append((k, total_ic / k))

        max_ic = max(score for _, score in ic_scores)
        threshold = max(0.055, max_ic - 0.008)

        best_len = max(ic_scores, key=lambda x: x[1])[0]
        for k, avg_ic in ic_scores:
            if avg_ic >= threshold:
                best_len = k
                break
        return best_len, ic_scores

    def find_key(self, clean_text: str, key_len: int) -> str:
        key_chars = []
        for i in range(key_len):
            column = clean_text[i::key_len]
            best_shift = 0
            best_score = float('inf')
            for shift in range(26):
                decrypted_col = self.caesar.decrypt(column, shift)
                score = chi_squared_score(decrypted_col)
                if score < best_score:
                    best_score = score
                    best_shift = shift
            key_chars.append(ALPHABET[best_shift])
        return "".join(key_chars)

    def crack(self, cipher_text: str, max_key_len: int = 20):
        clean_text = "".join(c.upper() for c in cipher_text if c.isascii() and c.isalpha())
        if len(clean_text) < 20:
            raise ValueError("Bản mã quá ngắn để phân tích tần suất chính xác.")

        key_len, ic_scores = self.find_key_length(clean_text, max_key_len)
        recovered_key = self.find_key(clean_text, key_len)
        plain_text = self.vigenere.decrypt(cipher_text, recovered_key)

        return {
            "key_length": key_len,
            "recovered_key": recovered_key,
            "plaintext": plain_text,
            "ic_scores": ic_scores,
        }


if __name__ == "__main__":
    print("=== 1. BẺ KHÓA CAESAR BẰNG VÉT CẠN ===")
    caesar = CaesarCipher()
    caesar_cipher = caesar.encrypt("This is a secret message from HUTECH University.", 3)
    res_caesar = CaesarCracker().crack(caesar_cipher)
    for k, text, sc in res_caesar["all_candidates"]:
        print(f"Key = {k:2d} | Chi2 = {sc:6.2f} | {text}")
    print(f"--> Khóa đúng nhất: {res_caesar['best_key']} | Bản rõ: {res_caesar['best_plaintext']}\n")

    print("=== 2. BẺ KHÓA VIGENÈRE BẰNG PHÂN TÍCH TẦN SUẤT ===")
    vigenere = VigenereCipher()
    sample = (
        "Information security is the practice of protecting information by mitigating "
        "information risks. Classical ciphers like Caesar and Vigenere were widely used "
        "in history, but today they can be broken easily using frequency analysis and "
        "modern computing power. Therefore, modern applications rely on AES and RSA."
    )
    vig_cipher = vigenere.encrypt(sample, "LEMON")
    res_vig = VigenereCracker().crack(vig_cipher, max_key_len=15)
    for k, ic in res_vig["ic_scores"]:
        mark = " <-- chọn" if k == res_vig["key_length"] else ""
        print(f"  Độ dài k = {k:2d} | Avg IC = {ic:.4f}{mark}")
    print(f"--> Khóa tìm được: {res_vig['recovered_key']}")
    print(f"--> Bản rõ:\n{res_vig['plaintext']}")
