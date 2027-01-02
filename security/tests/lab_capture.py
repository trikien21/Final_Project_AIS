"""Thí nghiệm tự chứa trên loopback Windows. Không đổi cấu hình ChatServer."""

import json
import os
import socket
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

from crypto.session import SignatureService, pack_secure_message, unpack_secure_message
from network.protocol import recv_json, send_json
from security.tls_service import (
    create_client_context, create_server_context, wrap_client_socket, wrap_server_socket,
)

HOST = "127.0.0.1"
MARKER = "HUTECH-Q4-DEMO"
SENDER = "QuyenLab"
WIRESHARK = Path(os.environ.get("ProgramFiles", "C:/Program Files")) / "Wireshark"


def observe(folder, mode, key, private, public):
    """Giới hạn bộ lọc vào cổng của listener thử nghiệm đang mở."""
    path = folder / (mode + ".pcap")
    secure = mode == "tls"
    if secure:
        server_ctx, client_ctx = create_server_context(), create_client_context()
    packet = ({"sender": SENDER, "message": MARKER} if mode == "plain"
              else pack_secure_message(key, SENDER, MARKER, private))
    # Hai mẫu đầu vào được chuẩn bị ở bên gửi. Mẫu thứ hai cố ý sai.
    invalid = dict(packet, **({"message": "Q4-CHANGED"} if mode == "plain"
                             else {"tag": "AAAAAAAAAAAAAAAAAAAAAA=="}))

    def receive():
        sock, _ = listener.accept()
        with sock:
            sock.settimeout(6)
            with (wrap_server_socket(sock, server_ctx) if secure else sock) as channel:
                samples = [recv_json(channel) for _ in range(2)]
                send_json(channel, {"received": len(samples)})
        if mode == "plain":
            assert [p["message"] for p in samples] == [MARKER, "Q4-CHANGED"]
            return "read_changed_text"
        valid, bad = [unpack_secure_message(key, p, public) for p in samples]
        assert valid["ok"] and valid["message"] == MARKER
        assert not bad["ok"] and bad["message"] is None
        return "rejected_invalid_tag"

    with socket.socket() as listener, ThreadPoolExecutor(max_workers=1) as pool:
        listener.bind((HOST, 0))
        listener.listen(1)
        listener.settimeout(8)
        port = listener.getsockname()[1]
        with subprocess.Popen([
            WIRESHARK / "dumpcap.exe", "-i", r"\Device\NPF_Loopback",
            "-f", f"host {HOST} and tcp port {port}", "-a", "duration:4",
            "-F", "pcap", "-w", str(path)
        ], stderr=subprocess.PIPE) as cap:
            time.sleep(1.6)
            if cap.poll() is not None:
                raise RuntimeError(cap.stderr.read())
            result = pool.submit(receive)
            with socket.create_connection((HOST, port), timeout=6) as sock:
                with (wrap_client_socket(sock, client_ctx, HOST) if secure else sock) as chan:
                    version = chan.version() if secure else None
                    send_json(chan, packet)
                    send_json(chan, invalid)
                    assert recv_json(chan)["received"] == 2
            outcome = result.result()
            _, err = cap.communicate(timeout=15)
            if cap.returncode:
                raise RuntimeError(err)

    fields = subprocess.check_output([
        WIRESHARK / "tshark.exe", "-n", "-r", str(path), "-d", f"tcp.port=={port},"
        + ("tls" if secure else "data"), "-T", "fields", "-e", "frame.number",
        "-e", "tcp.payload", "-e", "tls.handshake.type"
    ]).decode().splitlines()
    raw = b"".join(bytes.fromhex(row.split("\t")[1].replace(":", "")) for row in fields)
    assert fields and (MARKER.encode() in raw) == (mode == "plain")
    assert (SENDER.encode() in raw) == (not secure)
    if secure:
        assert any(row.endswith("\t2") for row in fields)
    return dict(mode=mode, port=port, frames=len(fields), tls=version,
                marker=MARKER.encode() in raw, sender=SENDER.encode() in raw, sample=outcome)


def main():
    folder = Path("evidence/wireshark/captures") / datetime.now().strftime("lab-%Y%m%d-%H%M%S")
    folder.mkdir(parents=True)
    print(folder, flush=True)
    private, public = SignatureService.generate_key_pair()
    key = os.urandom(32)
    results = []
    for mode in ("plain", "aes", "tls"):
        results.append(observe(folder, mode, key, private, public))
        print(results[-1], flush=True)
    (folder / "results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
