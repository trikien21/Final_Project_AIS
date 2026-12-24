import socket
import sys
import tempfile
import threading
from pathlib import Path

from crypto.session import (
    DiffieHellmanPeer,
    SignatureService,
    pack_secure_file,
    pack_secure_message,
    unpack_secure_file,
    unpack_secure_message,
)
from security.tls_service import create_client_context, wrap_client_socket

from .protocol import HOST, MAX_FILE_SIZE, PORT, recv_json, send_json


class ChatClient:
    def __init__(self, username: str, on_event, host: str = HOST, port: int = PORT):
        self.username = username
        self.on_event = on_event
        self.host = host
        self.port = port
        self.sock = None
        self.session_key = None
        self.private_pem = None
        self.public_pem = None
        self.peers = {}

    def connect(self) -> None:
        tls_context = create_client_context()
        self.private_pem, self.public_pem = SignatureService.generate_key_pair()
        dh = DiffieHellmanPeer()
        self.sock = socket.create_connection((self.host, self.port), timeout=10)
        try:
            self.sock = wrap_client_socket(self.sock, tls_context, self.host)
            send_json(self.sock, {
                "type": "hello",
                "username": self.username,
                "dh_pub": str(dh.public_key),
                "rsa_pub": self.public_pem.decode("utf-8"),
            })
            reply = recv_json(self.sock)
            if reply.get("type") != "hello_ack":
                raise ConnectionError(reply.get("message", "Bắt tay thất bại"))
            self.session_key = dh.derive_session_key(int(reply["dh_pub"]))
            self.peers = {name: pem.encode("utf-8") for name, pem in reply["peers"].items()}
            self.sock.settimeout(None)
        except Exception:
            self.sock.close()
            raise
        threading.Thread(target=self._receive_loop, daemon=True).start()

    def send_message(self, message: str) -> None:
        send_json(self.sock, pack_secure_message(
            self.session_key, self.username, message, self.private_pem
        ))

    def send_file(self, file_path: str) -> None:
        if Path(file_path).stat().st_size > MAX_FILE_SIZE:
            raise ValueError("Tệp vượt quá 35 MB")
        send_json(self.sock, pack_secure_file(
            self.session_key, self.username, file_path, self.private_pem
        ))

    def _open_packet(self, packet: dict) -> dict:
        sender = packet["sender"]
        public_pem = self.peers.get(sender)
        if public_pem is None:
            result = {"ok": False, "warning": "Cảnh báo: Không có khóa công khai của người gửi."}
        elif packet["type"] == "chat_message":
            result = unpack_secure_message(self.session_key, packet, public_pem)
        else:
            try:
                result = self._unpack_file(packet, public_pem)
            except OSError as e:
                result = {"ok": False, "warning": f"Không đọc được tệp: {e}"}
        return {"type": packet["type"], "sender": sender, **result}

    def _unpack_file(self, packet: dict, public_pem: bytes) -> dict:
        with tempfile.TemporaryDirectory() as temp_dir:
            result = unpack_secure_file(self.session_key, packet, public_pem, temp_dir)
            if result["ok"]:
                path = Path(result.pop("file_path"))
                result["filename"] = path.name
                result["data"] = path.read_bytes()
        return result
    
    def _receive_loop(self) -> None:
        try:
            while True:
                packet = recv_json(self.sock)
                if packet["type"] == "peer_joined":
                    self.peers[packet["username"]] = packet["rsa_pub"].encode("utf-8")
                elif packet["type"] == "peer_left":
                    self.peers.pop(packet["username"], None)
                elif packet["type"] in ("chat_message", "file"):
                    packet = self._open_packet(packet)
                self.on_event(packet)
        except (OSError, ValueError, KeyError):
            self.on_event({"type": "disconnected"})

    def close(self) -> None:
        if self.sock:
            try:
                self.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            self.sock.close()


def show(event: dict) -> None:
    kind = event["type"]
    if kind in ("chat_message", "file"):
        content = event.get("message") or event.get("filename") if event["ok"] else event["warning"]
        print(f"{event['sender']}: {content}")
    else:
        print(f"[{kind}] {event.get('username') or event.get('warning', '')}")


if __name__ == "__main__":
    client = ChatClient(sys.argv[1], show)
    client.connect()
    print("[TLS]", client.sock.version(), client.sock.cipher()[0])
    print("Đã kết nối. Đang online:", list(client.peers))
    print("Gõ tin nhắn, /file <đường dẫn> để gửi tệp, /quit để thoát")
    try:
        while (line := input()) != "/quit":
            try:
                if line.startswith("/file "):
                    client.send_file(line[6:].strip().strip('"'))
                elif line:
                    client.send_message(line)
            except (OSError, ValueError) as e:
                print("Lỗi:", e)
    finally:
        client.close()