"""Các hàm số học cho RSA: kiểm tra nguyên tố Miller-Rabin, sinh số nguyên tố, nghịch đảo modulo."""

import secrets

MILLER_RABIN_ROUNDS = 40


def _sieve(limit: int) -> list[int]:
    is_prime = bytearray([1]) * (limit + 1)
    is_prime[0:2] = b"\x00\x00"
    for i in range(2, int(limit**0.5) + 1):
        if is_prime[i]:
            is_prime[i * i :: i] = bytearray(len(is_prime[i * i :: i]))
    return [i for i, flag in enumerate(is_prime) if flag]


SMALL_PRIMES = _sieve(2000)


def is_probable_prime(n: int, rounds: int = MILLER_RABIN_ROUNDS) -> bool:
    """Miller-Rabin. Xác suất nhận nhầm hợp số là số nguyên tố <= 4^(-rounds)."""
    if n < 2:
        return False
    # Loại nhanh bằng phép chia thử với các số nguyên tố nhỏ
    for p in SMALL_PRIMES:
        if n % p == 0:
            return n == p

    # Phân tích n - 1 = 2^s * d với d lẻ
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1

    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2  # a thuộc [2, n-2]
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False  # a là bằng chứng n là hợp số
    return True


def generate_prime(bits: int) -> int:
    """Sinh số nguyên tố ngẫu nhiên đúng `bits` bit."""
    if bits < 16:
        raise ValueError("Số bit của số nguyên tố phải >= 16.")
    while True:
        candidate = secrets.randbits(bits)
        # Đặt 2 bit cao nhất để tích p*q đủ độ dài, bit thấp nhất để là số lẻ
        candidate |= (0b11 << (bits - 2)) | 1
        if is_probable_prime(candidate):
            return candidate


def extended_gcd(a: int, b: int) -> tuple[int, int, int]:
    """Euclid mở rộng: trả về (g, x, y) sao cho a*x + b*y = g."""
    old_r, r = a, b
    old_x, x = 1, 0
    old_y, y = 0, 1
    while r:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_x, x = x, old_x - q * x
        old_y, y = y, old_y - q * y
    return old_r, old_x, old_y


def mod_inverse(a: int, m: int) -> int:
    """Nghịch đảo của a theo modulo m."""
    g, x, _ = extended_gcd(a % m, m)
    if g != 1:
        raise ValueError("Không tồn tại nghịch đảo modulo.")
    return x % m
