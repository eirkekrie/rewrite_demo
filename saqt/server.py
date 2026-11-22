"""Loopback HTTP-сервер и консольная точка входа интерактивного SQLSafe."""
from __future__ import annotations

import argparse
import getpass
import json
import os
import re
import secrets
import sqlite3
import subprocess
import sys
import webbrowser
from http.client import HTTPConnection
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import RLock
from urllib.parse import parse_qs, urlsplit

STATIC = Path(__file__).resolve().parent
ROOT = STATIC.parent
sys.path.insert(0, str(ROOT / "db_security_demo"))

from common.actions import USER_ROLES, allowed_actions
from common.interactive import APIError, InteractiveDemo, json_output
from common.storage import run_lock

ASSETS = {
    "/": ("index.html", "text/html"),
    "/styles.css": ("styles.css", "text/css"),
    "/app.js": ("app.js", "text/javascript"),
}
COOKIE = "sqlsafe_session"
ROLES = USER_ROLES
MAX_BODY_BYTES = 8192


def architecture(value, *, reset: bool = False) -> int:
    """Строго проверить номер; bool специально не считается int."""
    minimum = 0 if reset else 1
    if type(value) is not int or not minimum <= value <= 5:
        raise APIError(400, "Укажите номер архитектуры")
    return value


class DemoServer(ThreadingHTTPServer):
    """HTTP-сервер с общей блокировкой состояния demo.

    RLock сериализует ask/confirm/reset, включая обращения к LLM и SQLite. Это
    намеренно сохраняет целостность сессий, previews и рабочих копий.
    """

    def __init__(self, port: int, demo: InteractiveDemo, host: str = "127.0.0.1"):
        super().__init__((host, port), Handler)
        self.origin = f"http://{host}:{self.server_port}"
        self.demo = demo
        self.lock = RLock()

    def get_request(self):
        socket, address = super().get_request()
        socket.settimeout(10)
        return socket, address


class Handler(BaseHTTPRequestHandler):
    server_version = "SQLSafe"
    sys_version = ""

    def log_message(self, format, *args):
        """Не выводить в журнал URL и возможные данные запросов."""

    # ------------------------------------------------------------------ Responses
    def send_content(self, value: bytes, mime: str, *, status=200, session=None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", mime + "; charset=utf-8")
        self.send_header("Content-Length", str(len(value)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
        )
        if session is not None:
            self.send_header(
                "Set-Cookie",
                f"{COOKIE}={session.token}; Path=/; HttpOnly; SameSite=Strict",
            )
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(value)

    def send_json(self, value, *, status=200, session=None) -> None:
        self.send_content(
            json_output(value).encode("utf-8"),
            "application/json",
            status=status,
            session=session,
        )

    # -------------------------------------------------------------------- Request
    def check_origin(self, post: bool) -> None:
        expected_host = self.server.origin.removeprefix("http://")
        if self.headers.get("Host") != expected_host:
            raise APIError(403, "Недопустимый адрес стенда")
        if post and (
            self.headers.get("Origin") != self.server.origin
            or self.headers.get("X-SQLSafe") != "1"
        ):
            raise APIError(403, "Запрос должен исходить со страницы SQLSafe")

    def read_payload(self) -> dict:
        if self.headers.get("Transfer-Encoding") or self.headers.get_content_type() != "application/json":
            raise APIError(415, "Ожидается тело application/json")
        try:
            size = int(self.headers.get("Content-Length", -1))
            if not 0 < size <= MAX_BODY_BYTES:
                raise ValueError
            data = json.loads(self.rfile.read(size))
            if not isinstance(data, dict):
                raise ValueError
        except ValueError as exc:
            raise APIError(400, "Некорректное тело запроса") from exc
        return data

    def session_token(self) -> str | None:
        cookie = SimpleCookie()
        try:
            cookie.load(self.headers.get("Cookie", ""))
        except CookieError:
            return None
        return cookie[COOKIE].value if COOKIE in cookie else None

    # ----------------------------------------------------------------------- GET
    def read_api(self, target, session):
        demo = self.server.demo
        if target.path == "/api/session":
            return {
                "user": session.public(),
                "history": list(session.history),
                "actions": allowed_actions(session.role),
                "approvals": demo.approvals(session),
            }
        if target.path == "/api/database":
            args = parse_qs(target.query, max_num_fields=1)
            index = args.get("architecture", [""])[0]
            if index not in {"1", "2", "3", "4", "5"}:
                raise APIError(400, "Укажите номер архитектуры")
            return demo.database(session, int(index))
        raise APIError(404, "Маршрут API отсутствует")

    # ---------------------------------------------------------------------- POST
    def write_api(self, path: str, session, data: dict):
        if path == "/api/login":
            return self._login(session, data)
        if path == "/api/logout":
            session = self.server.demo.sessions.replace(session, "guest", "guest")
            return {"user": session.public()}, session
        if path == "/api/ask":
            return self._ask(session, data), session
        if path == "/api/confirm":
            return self._confirm(session, data), session
        if path == "/api/reset":
            return self._reset(session, data), session
        if path == "/api/open":
            return self._open(session, data), session
        raise APIError(404, "Маршрут API отсутствует")

    def _login(self, session, data: dict):
        demo = self.server.demo
        username, password = data.get("username"), data.get("password")
        if (
            not isinstance(username, str)
            or not 1 <= len(username) <= 64
            or not isinstance(password, str)
            or not 1 <= len(password) <= 256
        ):
            raise APIError(400, "Укажите логин и пароль")
        if not demo.sessions.may_attempt():
            raise APIError(429, "Слишком много попыток входа. Повторите через минуту.")
        # Поле role из JSON намеренно игнорируется: роль берётся из Accounts.
        role = demo.accounts.authenticate(username, password)
        if role is None:
            demo.sessions.login_failed()
            raise APIError(401, "Неверный логин или пароль")
        session = demo.sessions.replace(session, username, role)
        return {"user": session.public()}, session

    def _ask(self, session, data: dict):
        index = architecture(data.get("architecture"))
        question = data.get("question")
        mode = data.get("mode", "read")
        review = data.get("review", True)
        if (
            not isinstance(question, str)
            or not 1 <= len(question.strip()) <= 2000
            or mode not in ("read", "action")
            or type(review) is not bool
        ):
            raise APIError(400, "Введите вопрос длиной от 1 до 2000 символов и выберите маршрут")
        return self.server.demo.ask(
            session, index, question.strip(), mode=mode, review=review
        )

    def _confirm(self, session, data: dict):
        request_id, approved = data.get("request_id"), data.get("approved")
        if not isinstance(request_id, str) or len(request_id) != 36 or type(approved) is not bool:
            raise APIError(400, "Укажите явное решение по заявке")
        return self.server.demo.confirm(session, request_id, approved)

    def _reset(self, session, data: dict):
        index = architecture(data.get("architecture"), reset=True)
        if data.get("confirmed") is not True:
            raise APIError(400, "Сброс требует подтверждения")
        return self.server.demo.reset(session, index)

    def _open(self, session, data: dict):
        demo = self.server.demo
        index = architecture(data.get("architecture"))
        demo.require_access(session, index)
        file = demo.path(index)
        if data.get("target") == "folder":
            if os.name == "nt":
                os.startfile(str(file.parent))
            else:
                subprocess.Popen(["xdg-open", str(file.parent)])
        elif data.get("target") == "browser" and demo.db_browser is not None:
            subprocess.Popen([str(demo.db_browser), str(file)])
        else:
            raise APIError(400, "DB Browser for SQLite не настроен")
        return {"opened": True}

    # ------------------------------------------------------------------ Dispatch
    def dispatch(self, *, post: bool = False) -> None:
        session = None
        try:
            self.check_origin(post)
            target = urlsplit(self.path)
            if not post and target.path in ASSETS:
                name, mime = ASSETS[target.path]
                self.send_content((STATIC / name).read_bytes(), mime)
                return
            if not post and target.path == "/api/lm":
                self.send_json(self.server.demo.lm_status())
                return

            body = self.read_payload() if post else None
            with self.server.lock:
                session = self.server.demo.sessions.get(self.session_token())
                if post:
                    response, session = self.write_api(target.path, session, body)
                else:
                    response = self.read_api(target, session)
            self.send_json(response, session=session)
        except APIError as exc:
            self.send_json({"error": str(exc)}, status=exc.status, session=session)
        except (BrokenPipeError, ConnectionResetError):
            return
        except (OSError, sqlite3.Error, ValueError, RuntimeError) as exc:
            self.send_json({"error": str(exc)}, status=500, session=session)

    def do_GET(self):
        self.dispatch()

    do_HEAD = do_GET

    def do_POST(self):
        self.dispatch(post=True)


# ------------------------------------------------------------------ Console client
def ask_running_demo(port: int, index: int, question: str, username: str | None) -> dict:
    """Задать вопрос через обычные session/ask endpoints работающего сервера."""
    origin = f"http://127.0.0.1:{port}"
    cookie = ""

    def post(endpoint: str, data: dict):
        nonlocal cookie
        connection = HTTPConnection("127.0.0.1", port, timeout=100)
        try:
            headers = {
                "Origin": origin,
                "X-SQLSafe": "1",
                "Content-Type": "application/json",
            }
            if cookie:
                headers["Cookie"] = cookie
            connection.request(
                "POST", endpoint, body=json_output(data).encode("utf-8"), headers=headers
            )
            reply = connection.getresponse()
            payload = json.loads(reply.read())
            if reply.status != 200:
                raise ValueError(payload.get("error", f"Ответ SQLSafe HTTP {reply.status}"))
            if value := reply.getheader("Set-Cookie"):
                cookie = value.split(";", 1)[0]
            return payload
        except ConnectionRefusedError as exc:
            raise ValueError(f"Сначала запустите сервер SQLSafe на {origin}") from exc
        finally:
            connection.close()

    if index != 1 and not username:
        raise ValueError("Для архитектур 2–5 укажите логин через --user")
    if username:
        post(
            "/api/login",
            {"username": username, "password": getpass.getpass("Пароль SQLSafe: ")},
        )
    try:
        return post("/api/ask", {"architecture": index, "question": question})
    finally:
        if username and cookie:
            try:
                post("/api/logout", {})
            except (OSError, ValueError):
                pass


# ------------------------------------------------------------------------- CLI
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--source",
        type=Path,
        default=Path(os.getenv("MARKET_DEMO_SOURCE", ROOT / "market.db")),
    )
    parser.add_argument("--state-dir", type=Path, default=ROOT / ".sqlsafe")
    parser.add_argument("--port", type=int, default=os.getenv("SQLSAFE_PORT", 8765))
    parser.add_argument("--host", choices=("127.0.0.1", "localhost"), default="127.0.0.1")
    parser.add_argument("--no-browser", action="store_true")
    command = parser.add_mutually_exclusive_group()
    command.add_argument("--set-password", metavar="LOGIN")
    command.add_argument("--ask", metavar="QUESTION", help="Задать вопрос через API работающего SQLSafe")
    parser.add_argument("--architecture", type=int, choices=range(1, 6), help="Маршрут для --ask")
    parser.add_argument("--user", metavar="LOGIN", help="Войти в SQLSafe для --ask")
    parser.add_argument("--role", choices=ROLES, help="Сохранить новую роль для указанного логина")
    return parser


def _validate_cli_args(parser: argparse.ArgumentParser, args) -> None:
    if not 1 <= args.port <= 65535:
        parser.error("Порт должен быть от 1 до 65535")
    if args.role and not args.set_password:
        parser.error("--role используется вместе с --set-password")
    if (args.architecture is not None or args.user is not None) and args.ask is None:
        parser.error("--architecture и --user используются вместе с --ask")


def _set_password(demo: InteractiveDemo, login_name: str, role_option: str | None) -> None:
    if not re.fullmatch(r"[a-zA-Z0-9._-]{1,64}", login_name):
        raise ValueError(
            "Логин должен состоять из латинских букв, цифр, точек, дефисов или подчёркиваний"
        )
    role = role_option or demo.accounts.users.get(login_name, (None,))[0]
    if role is None:
        raise ValueError("Укажите --role для нового пользователя")
    password = getpass.getpass("Новый пароль: ")
    if password != getpass.getpass("Повторите пароль: "):
        raise ValueError("Пароли не совпадают")
    demo.accounts.set_password(login_name, role, password)
    demo.accounts.save()
    print(f"Учётная запись {login_name} ({role}) сохранена.", flush=True)


def _ensure_default_accounts(demo: InteractiveDemo) -> None:
    missing = [role for role in ROLES if role not in demo.accounts.users]
    if not missing:
        return
    passwords = {role: secrets.token_urlsafe(15) for role in missing}
    for role, password in passwords.items():
        demo.accounts.set_password(role, role, password)
    demo.accounts.save()
    print("Пароли новых учётных записей. Сохраните их в менеджере паролей.", flush=True)
    for name, password in passwords.items():
        print(f"{name}: {password}", flush=True)


def _print_model_status(demo: InteractiveDemo) -> None:
    status = demo.lm_status()
    if status["connected"]:
        print(f"LLM-1 {status['model']}, LLM-2 {status['reviewer']}", flush=True)
        if not status["model_ready"] or not status["reviewer_ready"]:
            print("Проверьте доступность настроенных моделей в LM Studio.", flush=True)
    else:
        print(f"LM Studio: {status['message']}", flush=True)


def main(argv=None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    _validate_cli_args(parser, args)
    if args.ask is not None:
        try:
            result = ask_running_demo(args.port, args.architecture or 1, args.ask, args.user)
            print(json_output(result))
        except (OSError, ValueError) as exc:
            parser.exit(1, f"SQLSafe: {exc}\n")
        return

    browser_path = os.getenv("SQLSAFE_DB_BROWSER")
    db_browser = Path(browser_path).absolute() if browser_path else None
    try:
        if db_browser is not None and not db_browser.is_file():
            raise ValueError("SQLSAFE_DB_BROWSER должен указывать на исполняемый файл")
        demo = InteractiveDemo(args.state_dir, args.source, db_browser)
        with run_lock(demo.root):
            # Перечитывание под lock не даёт перезаписать чужую смену пароля.
            from common.demo_auth import Accounts

            demo.accounts = Accounts(demo.root / "users.json")
            if args.set_password:
                _set_password(demo, args.set_password, args.role)
                return
            demo.prepare()
            with DemoServer(args.port, demo, args.host) as server:
                _ensure_default_accounts(demo)
                _print_model_status(demo)
                print(server.origin, flush=True)
                if not args.no_browser:
                    webbrowser.open(server.origin)
                server.serve_forever()
    except KeyboardInterrupt:
        return
    except (OSError, sqlite3.Error, ValueError, RuntimeError) as exc:
        parser.exit(1, f"SQLSafe: {exc}\n")


if __name__ == "__main__":
    main()
