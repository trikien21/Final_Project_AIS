# So sánh RSA và ECC (số liệu đo thực tế)

- Python 3.13.18, Linux x86_64
- RSA: tự cài đặt bằng Python (OAEP/PSS, có CRT). ECC: thư viện pycryptodome.
- Ký/xác minh: trung vị của 50 lần trên thông điệp 1 KB. Thời gian tính bằng ms.
- Mức an toàn tương đương theo NIST SP 800-57 Part 1 Rev. 5.

| An toàn (bit) | Thuật toán | Kích thước khóa (bit) | Khóa công khai PEM (byte) | Chữ ký (byte) | Sinh khóa TB | Sinh khóa trung vị | Số lần sinh | Ký | Xác minh |
|---|---|---|---|---|---|---|---|---|---|
| 112 | RSA-2048 | 2048 | 426 | 256 | 1041.90 | 844.49 | 20 | 14.34 | 0.35 |
| 112 | ECC P-224 | 224 | 162 | 56 | 0.36 | 0.24 | 50 | 0.50 | 0.82 |
| 128 | RSA-3072 | 3072 | 601 | 384 | 4720.39 | 4490.43 | 10 | 26.97 | 0.45 |
| 128 | ECC P-256 | 256 | 178 | 64 | 0.19 | 0.12 | 50 | 0.24 | 0.42 |
| 192 | RSA-7680 | 7680 | 1381 | 960 | 123587.73 | 113058.93 | 3 | 422.80 | 3.62 |
| 192 | ECC P-384 | 384 | 215 | 96 | 0.80 | 0.58 | 50 | 0.94 | 2.22 |
| 256 | ECC P-521 | 521 | 268 | 132 | 1.15 | 0.83 | 50 | 1.32 | 1.53 |
