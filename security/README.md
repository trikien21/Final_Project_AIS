# Câu 4 – Tính năng nâng cao và đánh giá an toàn

Nguyễn Tấn Quyền – 2380601875

## TLS độc lập (Phase 06)

Theo mô hình socket của Lab 4 và bài SSL trong Lab 5 (trang 157–162). Module dùng `ssl` chuẩn của Python. Xem [thiết lập chứng chỉ](../certificates/README.md) trước khi chạy server lab.

1. Server tạo một `create_server_context()` và truyền socket đã accept cùng context vào `wrap_server_socket(sock, context)`.
2. Client tạo `create_client_context()` từ chứng chỉ công khai tin cậy và dùng `wrap_client_socket(sock, context, server_hostname)` với tên hoặc IP đích.
3. Hai phía đặt timeout trên socket TCP trước khi bắt tay. Sau khi thành công, chỉ sử dụng và đóng socket TLS trả về. Nếu lỗi, đóng kết nối và báo lỗi cho bên gọi.
4. `connection_info(sock)` trả về phiên bản, bộ mã và chứng chỉ phía đối tác. TLS xác thực máy chủ một chiều. Server không yêu cầu chứng chỉ của client.

Kiểm thử độc lập từ thư mục gốc bằng `python -B -m unittest -v security.tests.test_certificate security.tests.test_tls`. Bộ test dùng OpenSSL 3, chứng chỉ tạm và cổng TCP loopback do hệ điều hành cấp.

## TLS trong ứng dụng chat (Phase 11)

Client và server bắt tay TLS trước khi gửi gói `hello`. Để chạy thử cục bộ cần PyCryptodome và cặp chứng chỉ khớp nhau. Sau khi clone, làm theo [hướng dẫn tạo cặp chứng chỉ riêng](../certificates/README.md) vì khóa riêng không có trên Git. Mở ba terminal tại thư mục gốc và chạy lần lượt `python -B run_server.py`, `python -B -m network.client Quyen` và `python -B -m network.client Duong`. Kiểm tra dòng `[TLS]` trên mỗi client rồi gửi tin nhắn. Dùng `/quit` để thoát client.

## Giấu tin trong ảnh PNG (Phase 07)

Theo Lab 5, mục 5.5.4 (trang 167–170). Module `security.lsb_service` cần Pillow, khai báo riêng ở `security/requirements.txt`. Dùng ảnh PNG tĩnh RGB hoặc RGBA 8 bit mỗi kênh.

| Hàm | Kết quả |
|---|---|
| `capacity_bytes(image_path)` | Số byte UTF-8 tối đa, bằng số pixel nhân 3, chia 8 lấy phần nguyên, trừ 12 và giới hạn dưới ở 0. |
| `encode_image(image_path, message, output_path)` | Trả về đường dẫn ảnh PNG mới. Từ chối tin rỗng, quá dài hoặc đường dẫn đã tồn tại. |
| `decode_image(image_path)` | Trả về nguyên văn thông điệp hoặc báo lỗi nếu không đọc được dữ liệu LSB1 hợp lệ. |

Ảnh được duyệt từ trái sang phải, từ trên xuống dưới. Mỗi pixel lưu ba bit theo thứ tự R, G, B, giữ nguyên alpha. Mỗi byte được ghi từ bit cao đến bit thấp. Phần đầu gồm 4 byte ASCII `LSB1`, 4 byte độ dài UTF-8 và 4 byte CRC32 của thông điệp (số nguyên không dấu, big-endian).

Độ dài thay cho dấu kết thúc trong bài mẫu, nên ảnh tạo theo định dạng cũ của Lab 5 không tương thích trực tiếp. CRC32 giúp phát hiện lỗi dữ liệu. LSB không mã hóa thông điệp và CRC32 không xác thực người gửi. Giữ nguyên tệp PNG khi truyền, tránh đổi kích thước hoặc chuyển sang JPEG.

Kiểm thử từ thư mục gốc với Python có Pillow bằng `python -B -m unittest -v security.tests.test_lsb`. Ảnh kiểm thử chỉ tồn tại trong thư mục tạm.

## Base64 cho văn bản và tệp (Phase 08)

Theo Lab 5, mục 5.5.1 (trang 155–157). Module `security.base64_service` chỉ dùng thư viện chuẩn Python. Base64 biểu diễn dữ liệu dưới dạng ASCII, không bảo mật nội dung.

| Hàm cho bên tích hợp | Kết quả |
|---|---|
| `encode_text(text)` | Chuỗi Base64 từ văn bản UTF-8 |
| `decode_text(encoded)` | Văn bản UTF-8, giữ nguyên dấu cách và xuống dòng gốc |
| `encode_file(input_path, output_path)` | Đường dẫn tệp Base64 một dòng |
| `decode_file(input_path, output_path)` | Đường dẫn tệp đã khôi phục từng byte |

Hai hàm tệp nhận chuỗi đường dẫn hoặc `Path`, xử lý theo khối và trả về `Path`. Chọn tên tệp đích mới trong thư mục đã có. Tệp đã tồn tại gây `FileExistsError`, lỗi đọc ghi khác thuộc `OSError`. Dữ liệu rỗng cho kết quả rỗng. Khi đọc Base64, cho phép khoảng trắng ở hai đầu. Dữ liệu sai định dạng hoặc kết quả không phải UTF-8 trong `decode_text` gây `ValueError`.

Chạy từ thư mục gốc trong PowerShell, dùng dữ liệu mẫu công khai vì terminal có thể lưu lịch sử.

```powershell
python -B -m unittest -v security.tests.test_base64
python -B -m security.base64_service encode-text "hutech university"
python -B -m security.base64_service decode-text "aHV0ZWNoIHVuaXZlcnNpdHk="
$tmp = New-Item -ItemType Directory -Path (Join-Path $env:TEMP ([guid]::NewGuid().ToString()))
$encoded = Join-Path $tmp.FullName 'data.txt'
$restored = Join-Path $tmp.FullName 'restored.crt'
python -B -m security.base64_service encode-file certificates/server.crt $encoded
python -B -m security.base64_service decode-file $encoded $restored
(Get-FileHash certificates/server.crt).Hash -eq (Get-FileHash $restored).Hash
```

Kết quả mong đợi gồm 12 kiểm thử đạt, chuỗi `aHV0ZWNoIHVuaXZlcnNpdHk=`, văn bản gốc và `True` khi so sánh SHA-256 của hai tệp. Có thể thay cả hai chỗ `certificates/server.crt` bằng đường dẫn ảnh PNG và đổi tên tệp khôi phục thành `restored.png`.

## Giao diện Câu 4

Trong hai cửa sổ PowerShell tại thư mục gốc, chạy lần lượt `.\.venv\Scripts\python.exe -B run_server.py` và `.\.venv\Scripts\python.exe -B main.py`. Đăng nhập bằng tài khoản lab và mở **Bảo mật nâng cao**. Các phụ thuộc để chạy giao diện chính có trong `security/requirements-ui.txt`.

- **Kết nối TLS** đọc phiên Chat hiện tại, hiển thị bộ mã và danh tính máy chủ. Khi Chat ngắt kết nối, thông tin cũ được xóa trong lượt làm mới tiếp theo.
- **Giấu tin PNG** cho phép chọn ảnh, nhập tin và lưu thành ảnh mới. Bấm **Xóa nội dung** rồi **Trích xuất** để đọc lại. Gửi tệp PNG mới bằng chức năng gửi tệp của Chat.
- **Base64** hỗ trợ chuyển đổi hai chiều cho văn bản và tệp riêng biệt. Lưu tệp đích với tên mới.

## Kiểm thử và bằng chứng

Chạy tại thư mục gốc, dừng server thủ công trước khi chạy kiểm thử tích hợp vì chương trình tự mở cổng 5555.

```powershell
.\.venv\Scripts\python.exe -B -X utf8 -m unittest discover -s security/tests -v
.\.venv\Scripts\python.exe -B -X utf8 -m security.tests.phase12
.\.venv\Scripts\python.exe -B -X utf8 -m security.tests.lab_capture
```

Lệnh cuối dành cho máy Windows có Npcap, Wireshark, Dumpcap và TShark trong thư mục cài đặt mặc định. Nó chỉ mở các cổng tạm trên 127.0.0.1, dùng dữ liệu mẫu và ghi ba PCAP cùng results.json vào thư mục mới dưới `evidence/wireshark/captures`. Các mẫu sai được tạo ở bên gửi. Không thay đổi cấu hình TLS của ứng dụng chính.
