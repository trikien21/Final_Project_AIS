"""TLS một chiều cho socket TCP đã kết nối, độc lập với giao thức chat."""

from pathlib import Path
import socket
import ssl

from .certificate_service import SERVER_CERT, SERVER_KEY


def create_server_context(
    certfile: Path = SERVER_CERT, keyfile: Path = SERVER_KEY
) -> ssl.SSLContext:
    """Nạp chứng chỉ và khóa một lần, dùng chung cho các kết nối đến."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certfile, keyfile)
    return context


def create_client_context(certfile: Path = SERVER_CERT) -> ssl.SSLContext:
    """Chỉ tin chứng chỉ lab được cung cấp và kiểm tra tên hoặc IP qua SAN."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.hostname_checks_common_name = False
    context.load_verify_locations(cafile=str(certfile))
    return context


def wrap_client_socket(
    sock: socket.socket, context: ssl.SSLContext, server_hostname: str
) -> ssl.SSLSocket:
    """Bắt tay trước khi gửi dữ liệu. Bên gọi đặt timeout trên socket TCP."""
    if not context.check_hostname or context.verify_mode != ssl.CERT_REQUIRED:
        raise ValueError("Client phải xác minh chứng chỉ và danh tính máy chủ.")
    return context.wrap_socket(sock, server_hostname=server_hostname)


def wrap_server_socket(sock: socket.socket, context: ssl.SSLContext) -> ssl.SSLSocket:
    """Bắt tay trên socket do accept trả về, giữ nguyên timeout của socket."""
    return context.wrap_socket(sock, server_side=True)


def connection_info(sock: ssl.SSLSocket) -> dict:
    """Thông tin phiên và chứng chỉ phía đối tác cho giao diện sau này."""
    version, cipher = sock.version(), sock.cipher()
    if not version or not cipher:
        raise ValueError("Chưa có phiên TLS hoạt động.")
    return {
        "version": version,
        "cipher": cipher[0],
        "peer_certificate": sock.getpeercert(),
    }
