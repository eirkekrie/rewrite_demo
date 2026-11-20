"""Учётные записи и ограниченные по времени сессии локального стенда."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path

from common.actions import ROLE_GROUP
from common.storage import plain

PBKDF2_ITERATIONS = 600_000
ITERATIONS = PBKDF2_ITERATIONS
SESSION_SECONDS = 8 * 60 * 60
MAX_SESSIONS = 128
MAX_FAILURES_PER_MINUTE = 12
SALT_BYTES = 16
DIGEST_BYTES = 32


def password_digest(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS
    )


# Совместимость с прежним внутренним именем.
_digest = password_digest


class Accounts:
    """PBKDF2-хеши пользователей; открытые пароли нигде не сохраняются."""

    def __init__(self, path: Path):
        self.path = path
        plain(path)
        self.users: dict[str, tuple[str, bytes, bytes]] = {}
        if path.exists():
            self._load(path)

    def _load(self, path: Path) -> None:
        saved = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(saved, dict):
            raise ValueError("В users.json ожидается объект с учётными записями")
        for name, account in saved.items():
            try:
                salt = bytes.fromhex(account["salt"])
                digest = bytes.fromhex(account["digest"])
                role = account["role"]
            except (KeyError, TypeError, ValueError) as exc:
                raise ValueError(f"Некорректная запись пользователя {name}") from exc
            if (
                not isinstance(role, str)
                or role not in ROLE_GROUP
                or role == "guest"
                or len(salt) != SALT_BYTES
                or len(digest) != DIGEST_BYTES
            ):
                raise ValueError(f"Некорректная запись пользователя {name}")
            self.users[name] = (role, salt, digest)

    def set_password(self, username: str, role: str, password: str) -> None:
        if role not in ROLE_GROUP or role == "guest" or not 12 <= len(password) <= 256:
            raise ValueError("Требуется роль пользователя и пароль длиной от 12 до 256 символов")
        salt = secrets.token_bytes(SALT_BYTES)
        self.users[username] = (role, salt, password_digest(password, salt))

    def save(self) -> None:
        """Атомарно сохранить JSON с правами доступа только для владельца."""
        content = {
            name: {"role": role, "salt": salt.hex(), "digest": digest.hex()}
            for name, (role, salt, digest) in self.users.items()
        }
        temporary = self.path.with_name(self.path.name + "." + secrets.token_hex(8))
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        try:
            with os.fdopen(os.open(temporary, flags, 0o600), "w", encoding="utf-8") as file:
                json.dump(content, file, indent=2)
            os.replace(temporary, self.path)
        finally:
            temporary.unlink(missing_ok=True)

    def authenticate(self, username: str, password: str) -> str | None:
        # Для неизвестного имени выполняется такой же PBKDF2-расчёт, чтобы не
        # создавать очевидную разницу между отсутствующим и неверным паролем.
        role, salt, expected = self.users.get(
            username, (None, b"\0" * SALT_BYTES, b"\0" * DIGEST_BYTES)
        )
        if not hmac.compare_digest(password_digest(password, salt), expected):
            return None
        return role


@dataclass
class Session:
    username: str
    role: str
    token: str = field(default_factory=lambda: secrets.token_urlsafe(32))
    expires: float = field(default_factory=lambda: time.monotonic() + SESSION_SECONDS)
    history: deque = field(default_factory=lambda: deque(maxlen=50))
    pending: dict | None = None

    @property
    def group(self) -> str:
        return ROLE_GROUP[self.role]

    def public(self) -> dict[str, str]:
        return {"username": self.username, "role": self.role, "group": self.group}


class Sessions:
    """In-memory сессии, история неудачных входов и guest-сессия по умолчанию."""

    def __init__(self):
        self.active: dict[str, Session] = {}
        self.failures: deque[float] = deque()

    def get(self, token: str | None) -> Session:
        now = time.monotonic()
        self.active = {
            key: session for key, session in self.active.items() if session.expires > now
        }
        return self.active.get(token) or self.replace(None, "guest", "guest")

    def replace(self, previous: Session | None, username: str, role: str) -> Session:
        if previous is not None:
            self.active.pop(previous.token, None)
        if len(self.active) >= MAX_SESSIONS:
            del self.active[next(iter(self.active))]
        session = Session(username, role)
        self.active[session.token] = session
        return session

    def may_attempt(self) -> bool:
        now = time.monotonic()
        while self.failures and self.failures[0] <= now - 60:
            self.failures.popleft()
        return len(self.failures) < MAX_FAILURES_PER_MINUTE

    def login_failed(self) -> None:
        self.failures.append(time.monotonic())
