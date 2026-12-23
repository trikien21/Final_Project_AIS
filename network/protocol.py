import json
import struct

HOST = "127.0.0.1"
PORT = 5555
MAX_PACKET = 50 * 1024 * 1024
MAX_FILE_SIZE = 35 * 1024 * 1024


def send_json(sock, data: dict) -> None:
    payload = json.dumps(data, ensure_ascii=False).encode("utf-8")
    sock.sendall(struct.pack(">I", len(payload)) + payload)


def recv_exact(sock, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Kết nối đã bị đóng")
        buf.extend(chunk)
    return bytes(buf)


def recv_json(sock) -> dict:
    length = struct.unpack(">I", recv_exact(sock, 4))[0]
    if length > MAX_PACKET:
        raise ValueError("Gói tin vượt quá kích thước cho phép")
    return json.loads(recv_exact(sock, length).decode("utf-8"))