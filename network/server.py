import base64
import socket
import threading

from crypto.session import DiffieHellmanPeer, decrypt_bytes, encrypt_bytes
from security.tls_service import create_server_context, wrap_server_socket

from .protocol import HOST, PORT, recv_json, send_json


class ChatServer:
    def __init__(self, host: str = HOST, port: int = PORT):
        self.host = host
        self.port = port
        self.tls_context = create_server_context()
        self.clients = {}  # sock -> {"username", "session_key", "rsa_pub_pem"}
        self.lock = threading.Lock()

    def start(self) -> None:
        with socket.create_server((self.host, self.port)) as server:
            server.settimeout(1.0)  # để Ctrl+C dừng được trên Windows
            print(f"[Server] Đang lắng nghe {self.host}:{self.port}")
            while True:
                try:
                    sock, addr = server.accept()
                except socket.timeout:
                    continue
                threading.Thread(
                    target=self.handle_client, args=(sock, addr), daemon=True
                ).start()

    def handle_client(self, sock, addr) -> None:
        try:
            sock.settimeout(10)
            sock = wrap_server_socket(sock, self.tls_context)
            if not self.handshake(sock):
                return
            sock.settimeout(None)
            while True:
                packet = recv_json(sock)
                self.handle_packet(sock, packet)
        except (OSError, ValueError, KeyError, TypeError) as e:
            print(f"[Server] {addr} ngắt kết nối: {e}")
        finally:
            self.remove_client(sock)
            sock.close()

    def handshake(self, sock) -> bool:
        hello = recv_json(sock)
        if hello.get("type") != "hello":
            return False
        username = str(hello["username"]).strip()
        rsa_pub = str(hello["rsa_pub"])
        dh = DiffieHellmanPeer()
        session_key = dh.derive_session_key(int(hello["dh_pub"]))

        with self.lock:
            names = [c["username"] for c in self.clients.values()]
            if not username or username in names:
                send_json(sock, {"type": "error", "message": "Tên người dùng đang được sử dụng hoặc không hợp lệ."})
                return False
            peers = {c["username"]: c["rsa_pub_pem"] for c in self.clients.values()}
            send_json(sock, {"type": "hello_ack", "dh_pub": str(dh.public_key), "peers": peers})
            self.broadcast({"type": "peer_joined", "username": username, "rsa_pub": rsa_pub})
            self.clients[sock] = {
                "username": username,
                "session_key": session_key,
                "rsa_pub_pem": rsa_pub,
            }
        print(f"[Server] {username} đã tham gia ({len(self.clients)} client)")
        return True

    def handle_packet(self, sock, packet: dict) -> None:
        if packet.get("type") not in ("chat_message", "file"):
            return
        with self.lock:
            sender = self.clients[sock]
            try:
                nonce, ciphertext, tag = (
                    base64.b64decode(packet[k]) for k in ("nonce", "ciphertext", "tag")
                )
                plaintext = decrypt_bytes(sender["session_key"], nonce, ciphertext, tag)
            except ValueError:
                send_json(sock, {"type": "warning", "warning": "Cảnh báo: Server không giải mã được gói tin."})
                return
            for other, info in list(self.clients.items()):
                if other is sock:
                    continue
                encrypted = encrypt_bytes(info["session_key"], plaintext)
                forwarded = {**packet, "sender": sender["username"]}
                for key, value in encrypted.items():
                    forwarded[key] = base64.b64encode(value).decode("ascii")
                try:
                    send_json(other, forwarded)
                except OSError:
                    pass

    def broadcast(self, data: dict) -> None:
        """Chỉ gọi khi đang giữ self.lock."""
        for sock in list(self.clients):
            try:
                send_json(sock, data)
            except OSError:
                pass  # luồng của client đó sẽ tự dọn

    def remove_client(self, sock) -> None:
        with self.lock:
            info = self.clients.pop(sock, None)
            if info:
                self.broadcast({"type": "peer_left", "username": info["username"]})
                print(f"[Server] {info['username']} đã rời")