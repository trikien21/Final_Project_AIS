"""Đo thời gian sinh khóa, ký, xác minh của RSA và ECC rồi xuất bảng Markdown.

Chạy từ thư mục gốc dự án:  python -m crypto.asymmetric.benchmark
"""

import platform
import statistics
import time
from pathlib import Path

from .ecc_service import EccService
from .rsa_core import RsaService

OUTPUT_FILE = Path(__file__).with_name("SO_SANH.md")
MESSAGE = b"x" * 1024
SIGN_RUNS = 50

# (thuật toán, tham số, mức an toàn theo NIST SP 800-57, số lần sinh khóa)
CASES = [
    ("RSA", 2048, 112, 20),
    ("ECC", "P-224", 112, 50),
    ("RSA", 3072, 128, 10),
    ("ECC", "P-256", 128, 50),
    ("RSA", 7680, 192, 3),
    ("ECC", "P-384", 192, 50),
    ("ECC", "P-521", 256, 50),
]


def _measure(func, runs: int) -> list[float]:
    times = []
    for _ in range(runs):
        start = time.perf_counter()
        func()
        times.append((time.perf_counter() - start) * 1000)
    return times


def _run_case(name: str, param, keygen_runs: int) -> dict:
    service = RsaService if name == "RSA" else EccService
    keys = []
    keygen = _measure(lambda: keys.append(service.generate_key_pair(param)), keygen_runs)
    private_key, public_key = keys[-1]
    signature = service.sign(MESSAGE, private_key)
    if not service.verify(MESSAGE, signature, public_key):
        raise RuntimeError(f"Xác minh chữ ký thất bại: {name} {param}")

    if name == "RSA":
        key_bits, public_der_len = param, len(public_key.to_pem())
    else:
        key_bits = int(param.split("-")[1])
        public_der_len = len(service.to_pem(public_key))

    return {
        "key_bits": key_bits,
        "pem": public_der_len,
        "sig": len(signature),
        "keygen": statistics.mean(keygen),
        "keygen_median": statistics.median(keygen),
        "sign": statistics.median(_measure(lambda: service.sign(MESSAGE, private_key), SIGN_RUNS)),
        "verify": statistics.median(
            _measure(lambda: service.verify(MESSAGE, signature, public_key), SIGN_RUNS)
        ),
    }


def main() -> None:
    rows = []
    for name, param, security, runs in CASES:
        print(f"Đang đo {name} {param} ...", flush=True)
        r = _run_case(name, param, runs)
        label = f"{name}-{param}" if name == "RSA" else f"ECC {param}"
        rows.append(
            f"| {security} | {label} | {r['key_bits']} | {r['pem']} | {r['sig']} "
            f"| {r['keygen']:.2f} | {r['keygen_median']:.2f} | {runs} "
            f"| {r['sign']:.2f} | {r['verify']:.2f} |"
        )

    report = "\n".join(
        [
            "# So sánh RSA và ECC (số liệu đo thực tế)",
            "",
            f"- Python {platform.python_version()}, {platform.system()} {platform.machine()}",
            "- RSA: tự cài đặt bằng Python (OAEP/PSS, có CRT). ECC: thư viện pycryptodome.",
            f"- Ký/xác minh: trung vị của {SIGN_RUNS} lần trên thông điệp 1 KB. Thời gian tính bằng ms.",
            "- Mức an toàn tương đương theo NIST SP 800-57 Part 1 Rev. 5.",
            "",
            "| An toàn (bit) | Thuật toán | Kích thước khóa (bit) | Khóa công khai PEM (byte) "
            "| Chữ ký (byte) | Sinh khóa TB | Sinh khóa trung vị | Số lần sinh | Ký | Xác minh |",
            "|---|---|---|---|---|---|---|---|---|---|",
            *rows,
            "",
        ]
    )
    OUTPUT_FILE.write_text(report, encoding="utf-8")
    print(report)


if __name__ == "__main__":
    main()
