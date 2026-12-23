from classic.base_cipher import BaseCipher


class RailFenceCipher(BaseCipher):
    def __init__(self):
        pass

    def encrypt(self, text: str, key: int) -> str:
        num_rails = int(key)
        if num_rails < 2:
            raise ValueError("Số hàng (key) của Rail Fence phải lớn hơn hoặc bằng 2.")
        if num_rails >= len(text):
            return text

        rails = [[] for _ in range(num_rails)]
        rail_index = 0
        direction = 1  # 1: đi xuống, -1: đi lên

        for char in text:
            rails[rail_index].append(char)
            if rail_index == 0:
                direction = 1
            elif rail_index == num_rails - 1:
                direction = -1
            rail_index += direction

        cipher_text = ''.join(''.join(rail) for rail in rails)
        return cipher_text

    def decrypt(self, text: str, key: int) -> str:
        num_rails = int(key)
        if num_rails < 2:
            raise ValueError("Số hàng (key) của Rail Fence phải lớn hơn hoặc bằng 2.")
        if num_rails >= len(text):
            return text

        rail_lengths = [0] * num_rails
        rail_index = 0
        direction = 1
        for _ in range(len(text)):
            rail_lengths[rail_index] += 1
            if rail_index == 0:
                direction = 1
            elif rail_index == num_rails - 1:
                direction = -1
            rail_index += direction

        rails = []
        start = 0
        for length in rail_lengths:
            rails.append(list(text[start:start + length]))
            start += length

        plain_text = ""
        rail_index = 0
        direction = 1
        for _ in range(len(text)):
            plain_text += rails[rail_index].pop(0)
            if rail_index == 0:
                direction = 1
            elif rail_index == num_rails - 1:
                direction = -1
            rail_index += direction

        return plain_text
