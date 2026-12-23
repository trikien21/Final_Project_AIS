# Câu 2 - Mật mã khóa công khai (Lê Thành Đạt)

## Cài đặt và chạy (tại thư mục gốc dự án, Python 3.9+)

    pip install -r crypto/asymmetric/requirements.txt
    python -m ui.asymmetric.asymmetric_widget
    python -m unittest discover -s crypto/asymmetric/tests -t . -v
    python -m crypto.asymmetric.benchmark

## Thành phần

| Tệp | Nội dung |
|---|---|
| `number_theory.py` | Miller-Rabin (40 vòng), sinh số nguyên tố, Euclid mở rộng |
| `rsa_core.py` | RSA tự cài đặt: sinh khóa, OAEP, PSS, giải mã bằng CRT |
| `rsa_keys.py` | Lưu/tải khóa RSA dạng PEM PKCS#1 |
| `ecc_service.py` | ECDSA, ECDH, mã hóa lai ECIES (ECDH + HKDF + AES-256-GCM) |
| `benchmark.py` | Đo và ghi bảng `SO_SANH.md` |
| `ui/asymmetric/*.ui` | Giao diện hai tab, mở và sửa được bằng Qt Designer |

## Tích hợp vào cửa sổ chính

```python
from ui.asymmetric import AsymmetricWidget

tab_widget.addTab(AsymmetricWidget(), "Khóa công khai")
```

## Nhận xét RSA và ECC (xem số liệu ở `SO_SANH.md`)

- Cùng mức an toàn, ECC có khóa và chữ ký nhỏ hơn nhiều: ở mức 128 bit, khóa 256 bit so với 3072 bit.
- Sinh khóa RSA chậm và dao động lớn vì phải dò số nguyên tố. Sinh khóa ECC chỉ là một phép nhân điểm.
- RSA xác minh nhanh do số mũ công khai nhỏ (65537). Ký RSA chậm và tăng mạnh theo kích thước khóa.
- Giới hạn của phép đo: RSA chạy bằng Python thuần, ECC chạy trên thư viện có mã C.
  Vì vậy chênh lệch thời gian không chỉ do bản thân thuật toán.

## Hạn chế

- Khóa riêng được lưu ra tệp không có mật khẩu bảo vệ.
- Bản cài đặt RSA phục vụ học tập, không chống tấn công kênh kề (timing).
- Dữ liệu dài được RSA mã hóa theo từng khối độc lập, không phát hiện được việc đảo thứ tự khối.
  Thực tế nên dùng mã hóa lai (RSA bọc khóa AES).
- Khóa công khai chưa được xác thực (không có chứng chỉ), nên còn nguy cơ man-in-the-middle.
