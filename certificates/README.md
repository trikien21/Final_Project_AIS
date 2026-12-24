# Chứng chỉ TLS cho môi trường lab

Theo Lab 5, mục 5.5.2, OpenSSL tạo chứng chỉ máy chủ tự ký RSA 2048 bit, SHA-256, hiệu lực 365 ngày. Cấu hình `server-cert.cnf` khai báo SAN cho `localhost` và `127.0.0.1`, chỉ dành cho lab cục bộ.

Từ thư mục gốc dự án, chạy `python -m security.certificate_service` với OpenSSL 3 có trên PATH khi cần tạo cặp mới. Lệnh từ chối ghi đè nếu đã có một trong hai tệp.

- `server.crt` là chứng chỉ công khai. Phân phối đúng bản này cho client qua kênh tin cậy.
- `server.key` là khóa riêng không có mật khẩu để server lab tự nạp. Giới hạn quyền đọc ở tài khoản chạy server. Không chia sẻ, commit hoặc đưa vào ZIP nộp bài. Quy tắc Git trong thư mục này không loại khóa khỏi ZIP.

Nếu chỉ có chứng chỉ công khai sau khi clone, client có thể dùng nó để xác minh server tương ứng. Để dựng server lab riêng, lưu bản chứng chỉ cũ ở nơi khác trước khi tạo cặp mới và cập nhật bản tin cậy trên client. Không tắt xác minh khi kết nối lỗi.
