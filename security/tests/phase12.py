"""Kiểm thử chat qua TLS bằng ba client thật trên cùng một server cục bộ."""

import hashlib
import subprocess
import sys
from contextlib import ExitStack, contextmanager
from datetime import datetime
from pathlib import Path
from queue import Queue, Empty

from PIL import Image

from network.client import ChatClient
from network.protocol import HOST, PORT
from security.lsb_service import decode_image, encode_image
from security.tls_service import connection_info


ROOT = Path(__file__).resolve().parents[2]
NAMES = ("Quyen", "Duong", "Hoang")
HIDDEN = "HUTECH | Nguyễn Tấn Quyền | 2380601875"


def check(condition, description):
    if not condition:
        raise AssertionError(description)


@contextmanager
def local_server(directory):
    check(HOST == "127.0.0.1", "Chỉ chạy trên localhost")
    with subprocess.Popen(
        [sys.executable, "-B", "-X", "utf8", "-u", "run_server.py"],
        cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        encoding="utf-8",
    ) as server:
        first = server.stdout.readline()
        try:
            check(f"Đang lắng nghe {HOST}:{PORT}" in first,
                  "Không mở được server. Kiểm tra cổng và server.log.")
            yield first.strip()
        finally:
            # Chỉ dừng tiến trình do lần kiểm thử này tạo ra.
            if server.poll() is None:
                server.terminate()
            rest, _ = server.communicate(timeout=10)
            (directory / "server.log").write_text(first + rest, encoding="utf-8")


def receive(inbox, kind, name):
    try:
        event = inbox.get(timeout=10)
    except Empty as exc:
        raise AssertionError(f"{name} không nhận được {kind} sau 10 giây") from exc
    check(event["type"] == kind, f"{name} chờ {kind}, nhận {event['type']}")
    if kind in ("chat_message", "file"):
        check(event.get("ok") and event.get("hash_valid") and event.get("signature_valid"),
              f"{name} xác minh thất bại: {event.get('warning')}")
    return event


def run(directory, log):
    original = directory / "original.png"
    sent = directory / "sent.png"
    # Mẫu RGB có nhiều màu để kiểm tra cả tệp lớn hơn một bản ghi TLS.
    pixels = bytes((i * i // 317 + i // 7) % 256 for i in range(320 * 240 * 3))
    Image.frombytes("RGB", (320, 240), pixels).save(original)
    encode_image(original, HIDDEN, sent)
    check(decode_image(sent) == HIDDEN, "Ảnh nguồn không đọc được tin")
    data = sent.read_bytes()
    inboxes = {name: Queue() for name in NAMES}
    clients = {}
    with local_server(directory) as ready, ExitStack() as cleanup:
        log(ready)
        for name in NAMES:
            client = ChatClient(name, inboxes[name].put)
            client.connect()
            cleanup.callback(client.close)
            for peer in clients:
                joined = receive(inboxes[peer], "peer_joined", peer)
                check(joined["username"] == name, "Sai tên client vừa kết nối")
            clients[name] = client

        for name, client in clients.items():
            info = connection_info(client.sock)
            check(info["peer_certificate"], "Thiếu chứng chỉ server")
            check(set(client.peers) == set(NAMES) - {name}, "Danh sách online sai")
            log(f"[TLS] {name} | {info['version']} | {info['cipher']} | peers: {', '.join(client.peers)}")
        log("PASS 3/3 client cùng online")

        for sender, client in clients.items():
            message = f"Xin chào từ {sender} – kiểm thử TLS!"
            client.send_message(message)
            for name in NAMES:
                if name != sender:
                    event = receive(inboxes[name], "chat_message", name)
                    check(event["sender"] == sender and event["message"] == message,
                          f"Sai người gửi hoặc nội dung tại {name}")
                    log(f"[CHAT] {sender} -> {name} | {message}")
        log("PASS 6/6 lượt nhận tin đúng nội dung, SHA-256 và chữ ký")

        clients["Quyen"].send_file(str(sent))
        log(f"[PNG] Quyen | {len(data)} bytes | SHA-256 {hashlib.sha256(data).hexdigest()}")
        for name in ("Duong", "Hoang"):
            event = receive(inboxes[name], "file", name)
            check(event["sender"] == "Quyen" and event["filename"] == sent.name,
                  f"Sai tên file hoặc người gửi tại {name}")
            received = directory / f"received_{name}.png"
            received.write_bytes(event["data"])
            copy = received.read_bytes()
            log(f"[PNG] {name} | {len(copy)} bytes | SHA-256 {hashlib.sha256(copy).hexdigest()}")
            check(copy == data, f"Tệp nhận tại {name} khác ảnh đã gửi")
            text = decode_image(received)
            check(text == HIDDEN, f"Tin LSB không khớp tại {name}")
            log(f"[LSB] {name} | {text}")
        log("PASS 2/2 ảnh đúng từng byte, SHA-256, chữ ký và tin LSB")

        for name in reversed(NAMES):
            clients.pop(name).close()
            for peer in clients:
                left = receive(inboxes[peer], "peer_left", peer)
                check(left["username"] == name, "Sai sự kiện rời phòng")
        log("PASS Các client đã đóng kết nối và nhận đúng sự kiện rời phòng")


if __name__ == "__main__":
    now = datetime.now().astimezone()
    directory = ROOT / "evidence" / "tests" / now.strftime("phase12-%Y%m%d-%H%M%S-%f")
    directory.mkdir(parents=True)
    print("Bằng chứng:", directory)
    with (directory / "result.txt").open("x", encoding="utf-8") as report:
        def log(line):
            print(line, flush=True)
            print(line, file=report, flush=True)

        log(f"Secure Messenger | Phase 12 | {now.isoformat()} | Python {sys.version.split()[0]}")
        try:
            run(directory, log)
        except Exception as error:
            log(f"FAIL {error}")
            raise
        log("PASS Phase 12 | TLS 3/3 | Chat 6/6 | PNG + LSB 2/2")
