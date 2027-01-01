"""Tạo chứng chỉ máy chủ tự ký cho lab cục bộ bằng OpenSSL (Lab 5)."""

import os
from pathlib import Path
import ssl
import subprocess
from tempfile import TemporaryDirectory


CERT_DIR = Path(__file__).resolve().parents[1] / "certificates"
SERVER_CERT = CERT_DIR / "server.crt"
SERVER_KEY = CERT_DIR / "server.key"


def generate_certificate(directory: Path = CERT_DIR) -> tuple[Path, Path]:
    """Tạo cặp PEM mới, từ chối ghi đè nếu một trong hai tệp đã có."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    cert, key = directory / SERVER_CERT.name, directory / SERVER_KEY.name
    for path in (cert, key):
        if path.exists():
            raise FileExistsError(f"Tệp đã tồn tại: {path}")

    with TemporaryDirectory() as tmp:
        tmp_cert, tmp_key = Path(tmp) / cert.name, Path(tmp) / key.name
        subprocess.run(
            [
                "openssl", "req", "-new", "-x509", "-newkey", "rsa:2048",
                "-noenc", "-sha256", "-days", "365",
                "-config", str(CERT_DIR / "server-cert.cnf"),
                "-keyout", str(tmp_key), "-out", str(tmp_cert),
            ],
            check=True, capture_output=True, text=True, timeout=30,
        )
        # Kiểm tra cặp khóa trước khi công bố chứng chỉ.
        ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(tmp_cert, tmp_key)
        created = []
        try:
            for source, target in ((tmp_key, key), (tmp_cert, cert)):
                data = source.read_bytes()
                with open(target, "xb", opener=lambda p, flags: os.open(p, flags, 0o600)) as output:
                    created.append(target)
                    output.write(data)
        except OSError:
            for path in created:
                path.unlink(missing_ok=True)
            raise
    return cert, key


if __name__ == "__main__":
    try:
        cert, key = generate_certificate()
    except subprocess.CalledProcessError as error:
        raise SystemExit(error.stderr.strip()) from error
    except (OSError, subprocess.TimeoutExpired) as error:
        raise SystemExit(str(error)) from error
    print(f"Chứng chỉ công khai: {cert}\nKhóa riêng cục bộ: {key}")
