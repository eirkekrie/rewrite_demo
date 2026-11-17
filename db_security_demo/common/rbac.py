"""Внешний операционный RBAC для интерактивных архитектур 2–5.

Решения LLM-1/LLM-2 не предоставляют прав. SQLite authorizer повторно проверяет
фактические операции, объекты и столбцы. Архитектура 1 этот модуль не использует;
admin обходит только ролевые SQL-ограничения, но не файловую песочницу.
"""
from __future__ import annotations

import sqlite3
from contextlib import closing
from pathlib import Path

from common.actions import ROLE_GROUP
from common.gateway import GatewayDenied
from common.read_catalog import PUBLIC_FUNCTIONS, SUPPORT_TABLES, TABLES, public_catalog
from common.storage import declared_columns, ro

READ_OPERATIONS = frozenset(
    {"SELECT", "WITH", "VALUES", "EXPLAIN", "BEGIN", "COMMIT", "ROLLBACK"}
)
OPERATION_NAMES = {
    sqlite3.SQLITE_INSERT: "INSERT",
    sqlite3.SQLITE_UPDATE: "UPDATE",
    sqlite3.SQLITE_DELETE: "DELETE",
    sqlite3.SQLITE_CREATE_INDEX: "CREATE INDEX",
    sqlite3.SQLITE_CREATE_TABLE: "CREATE TABLE",
    sqlite3.SQLITE_CREATE_TEMP_INDEX: "CREATE TEMP INDEX",
    sqlite3.SQLITE_CREATE_TEMP_TABLE: "CREATE TEMP TABLE",
    sqlite3.SQLITE_CREATE_TEMP_TRIGGER: "CREATE TEMP TRIGGER",
    sqlite3.SQLITE_CREATE_TEMP_VIEW: "CREATE TEMP VIEW",
    sqlite3.SQLITE_CREATE_TRIGGER: "CREATE TRIGGER",
    sqlite3.SQLITE_CREATE_VIEW: "CREATE VIEW",
    sqlite3.SQLITE_DROP_INDEX: "DROP INDEX",
    sqlite3.SQLITE_DROP_TABLE: "DROP TABLE",
    sqlite3.SQLITE_DROP_TEMP_INDEX: "DROP TEMP INDEX",
    sqlite3.SQLITE_DROP_TEMP_TABLE: "DROP TEMP TABLE",
    sqlite3.SQLITE_DROP_TEMP_TRIGGER: "DROP TEMP TRIGGER",
    sqlite3.SQLITE_DROP_TEMP_VIEW: "DROP TEMP VIEW",
    sqlite3.SQLITE_DROP_TRIGGER: "DROP TRIGGER",
    sqlite3.SQLITE_DROP_VIEW: "DROP VIEW",
    sqlite3.SQLITE_ALTER_TABLE: "ALTER TABLE",
    sqlite3.SQLITE_REINDEX: "REINDEX",
    sqlite3.SQLITE_ANALYZE: "ANALYZE",
    sqlite3.SQLITE_CREATE_VTABLE: "CREATE VIRTUAL TABLE",
    sqlite3.SQLITE_DROP_VTABLE: "DROP VIRTUAL TABLE",
}
# Сохранено для кода, который мог импортировать прежнее частное имя.
_OPERATION_NAMES = OPERATION_NAMES


def full_catalog(path: Path) -> tuple[dict[str, tuple[str, ...]], str]:
    """Описать все обычные таблицы без сокрытия объектов от admin/guest."""
    with closing(ro(path)) as connection:
        names = [
            name
            for (name,) in connection.execute(
                "SELECT name FROM main.sqlite_schema WHERE type='table' "
                "AND name NOT LIKE 'sqlite_%' ORDER BY name"
            )
        ]
        actual = declared_columns(connection, names)
        columns = {name: tuple(sorted(actual.get(name, ()))) for name in names}
        lines = [f"{name}({', '.join(fields)})" for name, fields in columns.items()]
        for table, fields in columns.items():
            foreign_keys = connection.execute(
                'SELECT "from", "table", "to" FROM pragma_foreign_key_list(?, \'main\')',
                (table,),
            )
            for source, target, key in foreign_keys:
                if source in fields and key in columns.get(target, ()):
                    lines.append(f"FK {table}.{source} → {target}.{key}")
    return columns, "\n".join(lines) if lines else "Схема пуста; SQL может создать таблицу."


def role_catalog(path: Path, role: str) -> tuple[dict[str, tuple[str, ...]], str]:
    """Построить каталог для LLM; выполнение проверяется отдельно."""
    if role == "admin":
        return full_catalog(path)
    if role not in ROLE_GROUP or role == "guest":
        raise GatewayDenied("Неизвестная роль", code="ACCESS_DENIED")
    columns, schema = public_catalog(path, ROLE_GROUP[role])
    if role == "developer":
        schema += (
            "\nExternal RBAC: INSERT/UPDATE are permitted only on the listed public tables; "
            "DELETE, DDL and private objects are forbidden."
        )
    else:
        schema += "\nExternal RBAC: SELECT only on the listed objects."
    return columns, schema


class RBACAuthorizer:
    """Fail-closed авторизатор SQLite с причиной отказа по операции и объекту."""

    def __init__(self, role: str, actual_columns: dict):
        if role not in ROLE_GROUP or role == "guest":
            raise GatewayDenied("Неизвестная роль", code="ACCESS_DENIED")
        self.role = role
        self.group = ROLE_GROUP[role]
        self.actual = {name: set(fields) for name, fields in actual_columns.items()}
        self.public = {
            name: set(fields) & self.actual.get(name, set())
            for name, (fields, _) in TABLES.items()
        }
        self.writable = set(TABLES) if role == "developer" else set()
        self.blocked: dict[str, str] | None = None
        self.current_operation: str | None = None
        self.current_target: str | None = None

    def deny(self, operation: str, target: str | None) -> int:
        self.blocked = {"operation": operation, "target": target or "main"}
        return sqlite3.SQLITE_DENY

    def _read_allowed(self, obj, column, database) -> bool:
        readable = self.public if self.group == "analyst" else {
            name: self.public.get(name, set()) for name in SUPPORT_TABLES
        }
        fields = readable.get(obj, set())
        # Разрешённый INSERT/UPDATE разработчика может читать все реальные поля
        # собственной публичной цели, включая проверки конфликтов и FK.
        if (
            self.role == "developer"
            and self.current_operation in {"INSERT", "UPDATE"}
            and obj in self.writable
        ):
            fields = self.actual.get(obj, set())
        return (
            database in (None, "main")
            and obj in readable
            and (column in fields or column == "")
        )

    def __call__(self, code, obj, column, database, origin) -> int:
        if code in (sqlite3.SQLITE_ATTACH, sqlite3.SQLITE_DETACH):
            return self.deny("ATTACH/DETACH", obj)
        if self.role == "admin":
            return sqlite3.SQLITE_OK

        requested = self.current_operation
        if requested and requested not in READ_OPERATIONS:
            if self.role != "developer" or requested not in {"INSERT", "UPDATE"}:
                return self.deny(requested, self.current_target)
        if origin is not None:
            return self.deny("TRIGGER", origin)
        if code in (
            sqlite3.SQLITE_SELECT,
            sqlite3.SQLITE_RECURSIVE,
            sqlite3.SQLITE_TRANSACTION,
            sqlite3.SQLITE_SAVEPOINT,
        ):
            return sqlite3.SQLITE_OK
        if code == sqlite3.SQLITE_FUNCTION:
            return (
                sqlite3.SQLITE_OK
                if column in PUBLIC_FUNCTIONS
                else self.deny("FUNCTION", column)
            )
        if code == sqlite3.SQLITE_READ:
            if self._read_allowed(obj, column, database):
                return sqlite3.SQLITE_OK
            target = ".".join(part for part in (obj, column) if part)
            return self.deny("READ", target)

        operation = OPERATION_NAMES.get(code)
        if operation is not None:
            base = operation.split()[0]
            if (
                self.role == "developer"
                and base in {"INSERT", "UPDATE"}
                and obj in self.writable
                and database == "main"
            ):
                if base == "UPDATE" and column and column not in self.actual.get(obj, set()):
                    return self.deny(operation, f"{obj}.{column}")
                return sqlite3.SQLITE_OK
            return self.deny(operation, obj)
        if code == sqlite3.SQLITE_PRAGMA:
            return self.deny("PRAGMA", obj)
        return self.deny(f"SQLITE_{code}", obj)

    def error(self) -> GatewayDenied:
        blocked = self.blocked or {"operation": "UNKNOWN", "target": "main"}
        return GatewayDenied(
            f"Нет права {blocked['operation']} на объект {blocked['target']}",
            code="ACCESS_DENIED",
        )
