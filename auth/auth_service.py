"""Dịch vụ đăng ký và xác thực người dùng bằng mật khẩu băm có salt.

Thuật toán: PBKDF2-HMAC-SHA256 với salt 16 byte ngẫu nhiên riêng cho từng tài khoản
(dùng thư viện chuẩn `hashlib`, `hmac`, `os` — không cần cài thêm thư viện ngoài).
"""

import hashlib
import hmac
import json
import os
from pathlib import Path

DEFAULT_DB_PATH = Path(__file__).resolve().parent / "users.json"
DEFAULT_ITERATIONS = 100_000
SALT_SIZE = 16
LOGIN_ERROR_MSG = "Tên đăng nhập hoặc mật khẩu không đúng."


class AuthService:
    """Quản lý đăng ký, lưu trữ và kiểm tra mật khẩu người dùng."""

    def __init__(
        self,
        db_path: str | Path = DEFAULT_DB_PATH,
        iterations: int = DEFAULT_ITERATIONS,
    ):
        self.db_path = Path(db_path)
        self.iterations = iterations

    def hash_password(
        self, password: str, salt: bytes | None = None
    ) -> tuple[str, str]:
        """Trả về cặp (salt_hex, password_hash_hex)."""
        if salt is None:
            salt = os.urandom(SALT_SIZE)
        digest = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            self.iterations,
        )
        return salt.hex(), digest.hex()

    def _load_users(self) -> dict[str, dict]:
        if not self.db_path.exists():
            return {}
        try:
            content = self.db_path.read_text(encoding="utf-8").strip()
            return json.loads(content) if content else {}
        except (OSError, json.JSONDecodeError):
            return {}

    def _save_users(self, users: dict[str, dict]) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.db_path.write_text(
            json.dumps(users, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    def register(self, username: str, password: str) -> tuple[bool, str]:
        """Đăng ký tài khoản mới; mật khẩu được lưu dưới dạng băm có salt."""
        username = username.strip()
        if len(username) < 3:
            return False, "Tên đăng nhập phải có ít nhất 3 ký tự."
        if len(password) < 6:
            return False, "Mật khẩu phải có ít nhất 6 ký tự."

        users = self._load_users()
        if username in users:
            return False, "Tên đăng nhập đã tồn tại."

        salt_hex, hash_hex = self.hash_password(password)
        users[username] = {
            "salt": salt_hex,
            "password_hash": hash_hex,
            "iterations": self.iterations,
            "algorithm": "pbkdf2_hmac_sha256",
        }
        self._save_users(users)
        return True, "Đăng ký tài khoản thành công."

    def authenticate(self, username: str, password: str) -> tuple[bool, str]:
        """Xác thực thông tin đăng nhập bằng so sánh thời gian hằng."""
        username = username.strip()
        users = self._load_users()
        record = users.get(username)
        if not record:
            return False, LOGIN_ERROR_MSG

        salt = bytes.fromhex(record["salt"])
        iterations = int(record.get("iterations", self.iterations))
        expected_hash = record["password_hash"]

        computed = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            iterations,
        ).hex()

        if hmac.compare_digest(computed, expected_hash):
            return True, "Đăng nhập thành công."
        return False, LOGIN_ERROR_MSG
