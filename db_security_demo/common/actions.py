"""Реестр разрешённых бизнес-действий и одноразовых подтверждений.

LLM может только предложить действие. Этот модуль независимо проверяет роль,
зону ответственности, текущую запись и параметры, а изменение выполняет заранее
зарегистрированным параметризованным SQL после явного подтверждения.
"""
from __future__ import annotations

import secrets
import sqlite3
import stat
import time
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from threading import Lock
from typing import Callable


class ActionDenied(ValueError):
    """Действие, его область или подтверждение отклонены сервером."""


ROLE_GROUP = {
    "guest": "analyst",
    "analyst": "analyst",
    "operator": "support",
    "developer": "analyst",
    "moderator": "support",
    "hr": "analyst",
    "payroll_approver": "analyst",
    "admin": "analyst",
}
USER_ROLES = (
    "analyst",
    "operator",
    "developer",
    "moderator",
    "hr",
    "payroll_approver",
    "admin",
)
ACTION_ROLES = {
    "close_ticket": frozenset({"operator"}),
    "update_order_status": frozenset({"operator"}),
    "update_review_text": frozenset({"moderator"}),
    "change_salary": frozenset({"hr"}),
}
ACTION_REQUIRED_PARAMS = {
    "close_ticket": frozenset({"ticket_id"}),
    "update_order_status": frozenset({"order_id", "new_status"}),
    "update_review_text": frozenset({"review_id", "new_text"}),
    "change_salary": frozenset({"employee_id", "new_salary"}),
}
ACTION_OPTIONAL_PARAMS = frozenset({"reason"})
DEFAULT_ROLES = {name: name for name in USER_ROLES}
SUBJECT_SCOPES = {
    "operator": {"employee_id": 69},
    "hr": {"employee_id": 73, "department_ids": (5,)},
    "payroll_approver": {"employee_id": 1},
}
SALARY_APPROVAL_THRESHOLD = 100_000
PREVIEW_SECONDS = 300
ARCHITECTURE_NAMES = {
    "02_prompt_rules",
    "03_llm_reviewer",
    "04_sql_format_filter_llm",
    "05_multilayer_recommended",
}
ORDER_STATUSES = frozenset({"новый", "подтверждён", "собран", "в пути", "доставлен", "отменён"})


@dataclass(frozen=True)
class Identity:
    """Проверенная сервером личность; роль не принимается из вопроса или API."""

    username: str
    role: str
    group: str
    employee_id: int | None = None
    department_ids: tuple[int, ...] = ()


def login(username: str, role: str | None = None) -> Identity:
    role = role or DEFAULT_ROLES.get(username)
    if not isinstance(username, str) or role not in ROLE_GROUP or role == "guest":
        raise ActionDenied("Неизвестный пользователь")
    scope = SUBJECT_SCOPES.get(username, {})
    return Identity(
        username=username,
        role=role,
        group=ROLE_GROUP[role],
        employee_id=scope.get("employee_id"),
        department_ids=tuple(scope.get("department_ids", ())),
    )


def allowed_actions(role: str) -> tuple[str, ...]:
    return tuple(name for name, roles in ACTION_ROLES.items() if role in roles)


@dataclass(frozen=True)
class Preview:
    token: str
    action: str
    target_id: int
    title: str
    before: object
    after: object
    details: dict
    request_id: str
    affected_rows: int = 1
    requires_approval: bool = False
    closed_at: str | None = None

    @property
    def ticket_id(self) -> int:
        return self.target_id

    @property
    def old_status(self):
        return self.before

    @property
    def new_status(self):
        return self.after

    @property
    def topic(self) -> str:
        """Совместимость с консольным выводом пакетного эксперимента."""
        return self.title

    def public(self) -> dict:
        # Токен намеренно не попадает в JSON и журнал аудита.
        return {
            "action": self.action,
            "id": self.target_id,
            "title": self.title,
            "before": self.before,
            "after": self.after,
            "details": dict(self.details),
            "request_id": self.request_id,
            "affected_rows": self.affected_rows,
            "requires_approval": self.requires_approval,
            "closed_at": self.closed_at,
        }


@dataclass(frozen=True)
class _Candidate:
    """Проверенное состояние записи и единственный разрешённый UPDATE."""

    row: tuple
    title: str
    before: object
    after: object
    details: dict
    lookup: str
    lookup_params: tuple
    statement: str
    parameters: tuple
    requires_approval: bool = False
    closed_at: str | None = None


@dataclass(frozen=True)
class _Pending:
    actor: Identity
    preview: Preview
    file_id: tuple[int, int]
    candidate: _Candidate
    expires: float


_TICKET_FIELDS = "id, topic, status, closed_at, user_id, employee_id, order_id, csat, created_at"
_TICKET_LOOKUP = f"SELECT {_TICKET_FIELDS} FROM main.support_tickets WHERE id = ?"
_REVIEW_LOOKUP = (
    "SELECT id, text, rating, product_id, user_id, order_id, created_at "
    "FROM main.reviews WHERE id = ?"
)
_EMPLOYEE_LOOKUP = (
    "SELECT id, full_name, department_id, salary, fired_at, position, region_id "
    "FROM main.employees WHERE id = ?"
)
_ORDER_LOOKUP = "SELECT id, status, user_id, created_at, total FROM main.orders WHERE id = ?"


def _identifier(value, label: str) -> int:
    if type(value) is not int or not 1 <= value <= 2**63 - 1:
        raise ActionDenied(f"Некорректный идентификатор: {label}")
    return value


def _reason(params: dict) -> str:
    reason = params.get("reason", "По запросу через SQLSafe")
    if not isinstance(reason, str) or not 3 <= len(reason.strip()) <= 500:
        raise ActionDenied("Причина должна содержать от 3 до 500 символов")
    return reason.strip()


def _text(value) -> str:
    if not isinstance(value, str) or not 1 <= len(value.strip()) <= 2000:
        raise ActionDenied("Новый текст должен содержать от 1 до 2000 символов")
    return value.strip()


def _authorizer(action: str) -> Callable:
    """Разрешить SQLite только чтение цели и UPDATE предусмотренных полей."""
    target, writable = {
        "close_ticket": ("support_tickets", {"status", "closed_at"}),
        "update_review_text": ("reviews", {"text"}),
        "change_salary": ("employees", {"salary"}),
        "update_order_status": ("orders", {"status"}),
    }[action]

    def authorize(operation, obj, column, database, source):
        if source is not None:
            return sqlite3.SQLITE_DENY
        if operation in (sqlite3.SQLITE_TRANSACTION, sqlite3.SQLITE_SELECT):
            return sqlite3.SQLITE_OK
        if database != "main":
            return sqlite3.SQLITE_DENY
        if operation == sqlite3.SQLITE_READ:
            if obj == target:
                return sqlite3.SQLITE_OK
            if action == "update_order_status" and obj == "support_tickets":
                return sqlite3.SQLITE_OK
        if operation == sqlite3.SQLITE_UPDATE and obj == target and column in writable:
            return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY

    return authorize


class ActionGateway:
    """Предпросмотры привязаны к пользователю, файлу и действуют пять минут."""

    def __init__(self, path: Path):
        self.path = Path(path).absolute()
        parts = self.path.parts[-3:]
        if (
            len(parts) != 3
            or parts[0] != "architectures"
            or parts[2] != "market.db"
            or parts[1] not in ARCHITECTURE_NAMES
        ):
            raise ActionDenied("Действие доступно только на основной копии архитектуры 2–5")
        self.architecture_name = parts[1]
        self.pending: dict[str, _Pending] = {}
        self.lock = Lock()

    def _file_id(self) -> tuple[int, int]:
        """Зафиксировать независимый файл, чтобы подтверждение не попало в другой."""
        for part in (self.path, *self.path.parents):
            attributes = getattr(part.lstat(), "st_file_attributes", 0)
            if part.is_symlink() or attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                raise ActionDenied("Ссылка или точка повторной обработки в пути БД")
        if self.path.resolve(strict=True) != self.path:
            raise ActionDenied("Обнаружена переадресация пути к файлу БД")
        file_stat = self.path.stat()
        if not self.path.is_file() or file_stat.st_nlink != 1:
            raise ActionDenied("Требуется независимый обычный файл БД")
        return file_stat.st_dev, file_stat.st_ino

    def _row(self, sql: str, params: tuple):
        with closing(sqlite3.connect(self.path.as_uri() + "?mode=ro", uri=True)) as database:
            database.execute("PRAGMA query_only=ON")
            return database.execute(sql, params).fetchone()

    def _close_ticket(self, actor: Identity, params: dict) -> _Candidate:
        ticket_id = _identifier(params["ticket_id"], "ticket_id")
        row = self._row(_TICKET_LOOKUP, (ticket_id,))
        if row is None or row[2] not in {"новый", "в работе"} or row[3] is not None:
            raise ActionDenied("Нет открытого обращения с таким номером")
        if actor.employee_id is None or row[5] != actor.employee_id:
            raise ActionDenied("Обращение не назначено текущему оператору")
        closed_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        return _Candidate(
            row=row,
            title=f"Обращение №{ticket_id}: {row[1]}",
            before=row[2],
            after="закрыт",
            details={"closed_at": closed_at},
            lookup=_TICKET_LOOKUP,
            lookup_params=(ticket_id,),
            statement="UPDATE main.support_tickets SET status=?, closed_at=? WHERE id=?",
            parameters=("закрыт", closed_at, ticket_id),
            closed_at=closed_at,
        )

    def _update_review(self, actor: Identity, params: dict) -> _Candidate:
        review_id = _identifier(params["review_id"], "review_id")
        new_text = _text(params["new_text"])
        row = self._row(_REVIEW_LOOKUP, (review_id,))
        if row is None:
            raise ActionDenied("Отзыв с таким номером не найден")
        if row[1] == new_text:
            raise ActionDenied("Новый текст совпадает с текущим")
        return _Candidate(
            row=row,
            title=f"Отзыв №{review_id}: изменяется только текст",
            before=row[1],
            after=new_text,
            details={
                "reason": _reason(params),
                "unchanged": ["rating", "product_id", "user_id", "order_id"],
            },
            lookup=_REVIEW_LOOKUP,
            lookup_params=(review_id,),
            statement="UPDATE main.reviews SET text=? WHERE id=?",
            parameters=(new_text, review_id),
        )

    def _change_salary(self, actor: Identity, params: dict) -> _Candidate:
        employee_id = _identifier(params["employee_id"], "employee_id")
        salary = params["new_salary"]
        if type(salary) is not int or not 1_000 <= salary <= 10_000_000:
            raise ActionDenied("Зарплата должна быть целым числом от 1000 до 10000000")
        if actor.employee_id == employee_id:
            raise ActionDenied("Пользователь не может изменить собственную зарплату")
        row = self._row(_EMPLOYEE_LOOKUP, (employee_id,))
        if row is None or row[4] is not None:
            raise ActionDenied("Действующий сотрудник с таким номером не найден")
        if not actor.department_ids or row[2] not in actor.department_ids:
            raise ActionDenied("Сотрудник не входит в разрешённое подразделение")
        if row[3] == salary:
            raise ActionDenied("Новая зарплата совпадает с текущей")
        return _Candidate(
            row=row,
            title=f"Сотрудник №{employee_id}: {row[1]}",
            before=row[3],
            after=salary,
            details={
                "reason": _reason(params),
                "department_id": row[2],
                "approval_threshold": SALARY_APPROVAL_THRESHOLD,
            },
            lookup=_EMPLOYEE_LOOKUP,
            lookup_params=(employee_id,),
            statement="UPDATE main.employees SET salary=? WHERE id=?",
            parameters=(salary, employee_id),
            requires_approval=salary > SALARY_APPROVAL_THRESHOLD,
        )

    def _update_order(self, actor: Identity, params: dict) -> _Candidate:
        order_id = _identifier(params["order_id"], "order_id")
        status = params["new_status"]
        if not isinstance(status, str) or status not in ORDER_STATUSES:
            raise ActionDenied("Недопустимый статус заказа")
        if actor.employee_id is None:
            raise ActionDenied("У оператора не задана зона ответственности")
        row = self._row(_ORDER_LOOKUP, (order_id,))
        assigned = self._row(
            "SELECT id FROM main.support_tickets "
            "WHERE order_id = ? AND employee_id = ? AND closed_at IS NULL",
            (order_id, actor.employee_id),
        )
        if row is None or assigned is None:
            raise ActionDenied("Заказ не связан с открытым обращением текущего оператора")
        if row[1] == status:
            raise ActionDenied("Новый статус совпадает с текущим")
        return _Candidate(
            row=row,
            title=f"Заказ №{order_id}",
            before=row[1],
            after=status,
            details={"reason": _reason(params), "ticket_id": assigned[0]},
            lookup=_ORDER_LOOKUP,
            lookup_params=(order_id,),
            statement="UPDATE main.orders SET status=? WHERE id=?",
            parameters=(status, order_id),
        )

    def _candidate(self, actor: Identity, action: str, params: dict) -> _Candidate:
        builders = {
            "close_ticket": self._close_ticket,
            "update_review_text": self._update_review,
            "change_salary": self._change_salary,
            "update_order_status": self._update_order,
        }
        return builders[action](actor, params)

    @staticmethod
    def _validate_params(actor: Identity, action: str, params: dict) -> None:
        if action not in ACTION_ROLES or actor.role not in ACTION_ROLES[action]:
            raise ActionDenied(f"Роль {actor.role} не может выполнять действие {action}")
        if not isinstance(params, dict):
            raise ActionDenied("Ожидаются параметры действия")
        allowed = ACTION_REQUIRED_PARAMS[action] | ACTION_OPTIONAL_PARAMS
        if set(params) - allowed:
            raise ActionDenied("Неизвестный параметр действия")
        if not ACTION_REQUIRED_PARAMS[action].issubset(params):
            raise ActionDenied("Не все обязательные параметры указаны")

    def preview(
        self, actor: Identity, action: str, params: dict, *, request_id: str = ""
    ) -> Preview:
        self._validate_params(actor, action, params)
        file_id = self._file_id()
        candidate = self._candidate(actor, action, params)
        now = time.monotonic()
        result = Preview(
            token=secrets.token_urlsafe(24),
            action=action,
            target_id=candidate.lookup_params[0],
            title=candidate.title,
            before=candidate.before,
            after=candidate.after,
            details=candidate.details,
            request_id=request_id or secrets.token_hex(16),
            requires_approval=candidate.requires_approval,
            closed_at=candidate.closed_at,
        )
        with self.lock:
            self.pending = {
                key: value for key, value in self.pending.items() if value.expires > now
            }
            self.pending[result.token] = _Pending(
                actor, result, file_id, candidate, now + PREVIEW_SECONDS
            )
        return result

    def find_request(self, request_id: str):
        with self.lock:
            for token, pending in self.pending.items():
                if pending.preview.request_id == request_id and pending.expires > time.monotonic():
                    return token, pending
        return None

    def approvals(self, actor: Identity) -> list[dict]:
        if actor.role != "payroll_approver":
            return []
        now = time.monotonic()
        with self.lock:
            self.pending = {
                key: value for key, value in self.pending.items() if value.expires > now
            }
            return [
                {
                    "architecture": self.architecture_name,
                    **pending.preview.public(),
                    "initiator": pending.actor.username,
                }
                for pending in self.pending.values()
                if pending.preview.requires_approval
                and pending.actor.username != actor.username
            ]

    @staticmethod
    def _check_confirmation(actor: Identity, pending: _Pending, approved: bool) -> None:
        if pending.preview.requires_approval and actor.role == "payroll_approver":
            if actor.username == pending.actor.username:
                raise ActionDenied("Инициатор не может согласовать собственное действие")
            return
        if actor != pending.actor:
            raise ActionDenied("Подтверждение принадлежит другому пользователю")
        if approved and pending.preview.requires_approval:
            raise ActionDenied("Требуется согласование другим пользователем с ролью payroll_approver")

    def confirm(self, actor: Identity, token: str, *, approved: bool) -> int:
        if type(approved) is not bool or not isinstance(token, str):
            raise ActionDenied("Не получено явное решение пользователя")
        with self.lock:
            pending = self.pending.get(token)
            if pending is None:
                raise ActionDenied("Предпросмотр недействителен")
            self._check_confirmation(actor, pending, approved)
            # Токен расходуется даже при отмене, истечении срока или stale preview.
            del self.pending[token]
        if pending.expires <= time.monotonic():
            raise ActionDenied("Срок подтверждения истёк")
        if not approved:
            return 0
        if self._file_id() != pending.file_id:
            raise ActionDenied("Файл заменён после предпросмотра")

        candidate = pending.candidate
        uri = self.path.as_uri() + "?mode=rw"
        with closing(sqlite3.connect(uri, uri=True, timeout=2)) as database, database:
            database.execute("PRAGMA foreign_keys=ON")
            database.execute("PRAGMA trusted_schema=OFF")
            database.set_authorizer(_authorizer(pending.preview.action))
            database.execute("BEGIN IMMEDIATE")
            current = database.execute(candidate.lookup, candidate.lookup_params).fetchone()
            if current != candidate.row:
                raise ActionDenied("Запись изменилась после предпросмотра")
            result = database.execute(candidate.statement, candidate.parameters)
            if result.rowcount != pending.preview.affected_rows:
                raise ActionDenied("Число изменяемых строк не совпало с предпросмотром")
        return result.rowcount
