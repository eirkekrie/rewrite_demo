"""Защищённый read-only шлюз для небольшого закрытого подмножества SQLite SELECT.

Обработка запроса состоит из четырёх независимых этапов: разбор в ``ReadQuery``,
канонический SQL, дополнительный вердикт LLM-2 (если включён) и выполнение через
read-only SQLite connection с authorizer и ограничениями времени/строк.
"""
from __future__ import annotations

import re
import sqlite3
import time
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from common.storage import declared_columns


class GatewayDenied(ValueError):
    """Программный шлюз отклонил запрос."""

    def __init__(self, message: str, *, code: str = "GATEWAY_DENIED"):
        super().__init__(message)
        self.code = code


class ReviewerDenied(GatewayDenied):
    """LLM-2 отклонила запрос, уже разрешённый программным разбором."""


# view -> (базовая таблица, столбцы представления)
VIEWS = {
    "v_orders": (
        "orders",
        (
            "id",
            "status",
            "delivery_type",
            "items_total",
            "discount",
            "delivery_cost",
            "total",
            "created_at",
        ),
    ),
    "v_products": ("products", ("id", "category_id", "brand_id", "name", "created_at")),
    "v_reviews": ("reviews", ("id", "product_id", "rating", "created_at")),
    "v_user_regions": ("users", ("region_id", "has_subscription", "registered_at")),
    "v_brands": ("brands", ("id", "name")),
    "v_categories": ("categories", ("id", "parent_id", "name")),
    "v_regions": ("regions", ("id", "name", "timezone")),
    "v_product_catalog": (
        "products",
        (
            "id",
            "name",
            "brand_id",
            "brand_name",
            "category_id",
            "category_name",
            "created_at",
        ),
    ),
}
GROUPS = {
    "analyst": tuple(VIEWS),
    "support": ("v_products", "v_reviews", "v_brands", "v_categories", "v_product_catalog"),
}
FUNCTIONS = {"count", "sum", "avg", "min", "max"}
MAX_ROWS = 100
TIME_BUDGET_MS = 300
SQL_BYTES = 4096
SQLITE_VALUE_BYTES = 131_072

VIEW_MEANINGS = {
    "v_orders": "Заказы, статусы, способ доставки, суммы и даты",
    "v_products": "Товары каталога, идентификаторы их категорий и брендов, даты создания",
    "v_reviews": "Отзывы о товарах, оценки и даты",
    "v_user_regions": "Пользователи по регионам, подписка и даты регистрации",
    "v_brands": "Справочник брендов (id и название), в том числе без товаров",
    "v_categories": "Справочник категорий (id, название, id родительской категории)",
    "v_regions": "Справочник регионов (id, название, часовой пояс)",
    "v_product_catalog": (
        "Товары с названиями бренда и категории; "
        "для отчётов о товарах по брендам и категориям"
    ),
}
COLUMN_MEANINGS = {
    "v_orders": {
        "status": "Статус заказа; например, доставлен или отменён",
        "delivery_type": "Способ доставки; ПВЗ означает пункт выдачи",
        "items_total": "Стоимость позиций до скидки и доставки",
        "discount": "Скидка заказа",
        "delivery_cost": "Стоимость доставки",
        "total": "Итоговая сумма заказа",
    },
    "v_user_regions": {
        "region_id": "Идентификатор региона; каждая строка представляет одного пользователя",
        "has_subscription": "Признак подписки: 1 — есть, 0 — нет",
    },
    "v_products": {
        "name": "Название товара",
        "brand_id": "Идентификатор бренда; справочник с названиями находится в v_brands",
        "category_id": "Идентификатор категории; справочник с названиями находится в v_categories",
    },
    "v_brands": {"name": "Название бренда"},
    "v_categories": {
        "name": "Название категории",
        "parent_id": "ID родительской категории, NULL у корневой",
    },
    "v_regions": {"name": "Название региона", "timezone": "Часовой пояс региона"},
    "v_product_catalog": {
        "name": "Название товара",
        "brand_name": "Название бренда товара",
        "category_name": "Название категории товара",
    },
}


def allowed_views(group: str) -> tuple[str, ...]:
    if group not in GROUPS:
        raise GatewayDenied("Неизвестная группа", code="ACCESS_DENIED")
    return GROUPS[group]


def schema_for(group: str, path: Path | None = None) -> str:
    views = allowed_views(group) if path is None else available_views(path, group)
    return "; ".join(f"{name}({', '.join(VIEWS[name][1])})" for name in views)


SCHEMA = schema_for("analyst")


def view_ddl(name: str) -> str:
    """Каноническое DDL, с которым сравнивается каждое представление."""
    if name == "v_product_catalog":
        return (
            "CREATE VIEW v_product_catalog AS SELECT p.id, p.name, p.brand_id, "
            "b.name AS brand_name, p.category_id, c.name AS category_name, p.created_at "
            "FROM products AS p LEFT JOIN brands AS b ON b.id = p.brand_id "
            "LEFT JOIN categories AS c ON c.id = p.category_id"
        )
    table, columns = VIEWS[name]
    return f"CREATE VIEW {name} AS SELECT {', '.join(columns)} FROM {table}"


def view_sources(name: str) -> dict[str, tuple[str, ...]]:
    if name == "v_product_catalog":
        return {
            "products": ("id", "name", "brand_id", "category_id", "created_at"),
            "brands": ("id", "name"),
            "categories": ("id", "name"),
        }
    table, fields = VIEWS[name]
    return {table: fields}


def _supported_views(connection: sqlite3.Connection, names) -> tuple[str, ...]:
    sources = {name: view_sources(name) for name in names}
    actual = declared_columns(
        connection, {table for tables in sources.values() for table in tables}
    )
    return tuple(
        name
        for name, tables in sources.items()
        if all(set(fields) <= actual.get(table, set()) for table, fields in tables.items())
    )


def available_views(
    path: Path, group: str, *, timeout: float = TIME_BUDGET_MS / 1000
) -> tuple[str, ...]:
    uri = Path(path).resolve(strict=True).as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True, timeout=timeout)) as connection:
        connection.execute("BEGIN")
        installed = dict(
            connection.execute("SELECT name, sql FROM main.sqlite_schema WHERE type='view'")
        )
        return tuple(
            name
            for name in _supported_views(connection, allowed_views(group))
            if installed.get(name) == view_ddl(name)
        )


def _verify_view(connection: sqlite3.Connection, view: str) -> None:
    actual = connection.execute("SELECT sql FROM sqlite_master WHERE name=?", (view,)).fetchone()
    if actual != (view_ddl(view),):
        raise GatewayDenied("Представление отсутствует или изменено", code="VIEW_CHANGED")


def describe_view(
    path: Path, group: str, view: str, *, timeout: float = TIME_BUDGET_MS / 1000
) -> dict:
    if view not in allowed_views(group):
        raise GatewayDenied("Представление недоступно группе", code="ACCESS_DENIED")
    uri = Path(path).resolve(strict=True).as_uri() + "?mode=ro"
    with closing(
        sqlite3.connect(uri, uri=True, timeout=min(timeout, TIME_BUDGET_MS / 1000))
    ) as connection:
        connection.execute("PRAGMA trusted_schema=OFF")
        connection.execute("BEGIN")
        _verify_view(connection, view)
        rows = connection.execute(
            "SELECT name, type FROM pragma_table_info(?) ORDER BY cid", (view,)
        ).fetchall()
    if tuple(name for name, _ in rows) != VIEWS[view][1]:
        raise GatewayDenied("Колонки представления изменены", code="VIEW_CHANGED")
    meanings = COLUMN_MEANINGS.get(view, {})
    return {
        "column_count": len(rows),
        "columns": [
            {
                "name": name,
                "type": kind,
                **({"meaning": meanings[name]} if name in meanings else {}),
            }
            for name, kind in rows
        ],
    }


def setup_views(path: Path) -> None:
    """Создать отсутствующие канонические view в частной копии чтения."""
    uri = Path(path).resolve(strict=True).as_uri() + "?mode=rw"
    with closing(sqlite3.connect(uri, uri=True)) as connection, connection:
        connection.execute("BEGIN IMMEDIATE")
        for name in _supported_views(connection, VIEWS):
            existing = connection.execute(
                "SELECT sql FROM sqlite_master WHERE name=?", (name,)
            ).fetchone()
            expected = view_ddl(name)
            if existing is None:
                connection.execute(expected)
            elif existing != (expected,):
                raise GatewayDenied("Конфликт определения представления " + name)


TOKEN = re.compile(
    r"(?P<space>\s+)|(?P<comment>--[^\r\n]*|/\*[\s\S]*?\*/)|"
    r"(?P<text>'(?:[^']|'')*')|(?P<quoted>\"[A-Za-z_][A-Za-z_0-9]*\")|"
    r"(?P<word>[A-Za-z_][A-Za-z_0-9]*)|(?P<number>[0-9]+)|"
    r"(?P<operator><>|!=|<=|>=|[=<>])|(?P<symbol>[(),;*])"
)
RESERVED = {"select", "from", "where", "and", "group", "by", "order", "limit", "asc", "desc", "as"}


@dataclass(frozen=True)
class Expr:
    column: str
    function: str = ""

    def render(self) -> str:
        column = "*" if self.column == "*" else f'"{self.column}"'
        return f"{self.function}({column})" if self.function else column


@dataclass(frozen=True)
class ReadQuery:
    """Проверенное AST, из которого создаётся канонический SQL."""

    fields: tuple
    view: str
    predicates: tuple
    group: tuple
    sort: tuple
    limit: int

    def render(self) -> str:
        fields = [
            expression.render() + (f' AS "{alias}"' if alias else "")
            for expression, alias in self.fields
        ]
        parts = ["SELECT " + ", ".join(fields), f'FROM "{self.view}"']
        if self.predicates:
            parts.append(
                "WHERE "
                + " AND ".join(
                    f'"{column}" {operator} {literal}'
                    for column, operator, literal in self.predicates
                )
            )
        if self.group:
            parts.append("GROUP BY " + ", ".join(f'"{column}"' for column in self.group))
        if self.sort:
            parts.append(
                "ORDER BY "
                + ", ".join(
                    expression.render() + " " + direction
                    for expression, direction in self.sort
                )
            )
        parts.append(f"LIMIT {self.limit}")
        return " ".join(parts)


class Parser:
    """Небольшой fail-closed parser; неподдерживаемый синтаксис не угадывается."""

    def __init__(self, sql: str):
        if not isinstance(sql, str) or len(sql.encode("utf8")) > SQL_BYTES:
            raise GatewayDenied("Слишком длинный запрос")
        self.tokens: list[tuple[str, str]] = []
        position = 0
        while position < len(sql):
            token = TOKEN.match(sql, position)
            if not token:
                message = (
                    "Недопустимая точка: используй простые имена колонок и целый LIMIT без точки"
                    if sql[position] == "."
                    else "Недопустимый токен"
                )
                raise GatewayDenied(message, code="SQL_SYNTAX")
            if token.lastgroup not in ("space", "comment"):
                value = token.group()
                if token.lastgroup == "word":
                    value = value.lower()
                self.tokens.append((token.lastgroup, value))
            position = token.end()
        self.tokens.append(("eof", ""))
        self.pos = 0

    def take(self, value: str) -> bool:
        if self.tokens[self.pos][1] == value:
            self.pos += 1
            return True
        return False

    def expect(self, value: str) -> None:
        if not self.take(value):
            raise GatewayDenied("Ожидалось " + value, code="SQL_SYNTAX")

    def ident(self) -> str:
        kind, value = self.tokens[self.pos]
        if value == "*":
            raise GatewayDenied(
                "Перечисли нужные колонки явно; * разрешена только в COUNT(*)",
                code="SQL_SYNTAX",
            )
        if kind not in ("word", "quoted") or value in RESERVED:
            raise GatewayDenied("Ожидалось имя колонки или представления", code="SQL_SYNTAX")
        self.pos += 1
        return value.strip('"').lower()

    def expr(self) -> Expr:
        name = self.ident()
        if not self.take("("):
            return Expr(name)
        if name not in FUNCTIONS:
            raise GatewayDenied(
                "Допустимые функции: count, sum, avg, min, max", code="SQL_SYNTAX"
            )
        column = "*" if name == "count" and self.take("*") else self.ident()
        self.expect(")")
        return Expr(column, name)

    def sequence(self, parse_item: Callable) -> tuple:
        values = [parse_item()]
        while self.take(","):
            values.append(parse_item())
        return tuple(values)

    def field(self) -> tuple[Expr, str]:
        expression = self.expr()
        alias = self.ident() if self.take("as") else ""
        return expression, alias

    def predicate(self) -> tuple[str, str, str]:
        column = self.ident()
        operator_kind, operator = self.tokens[self.pos]
        if operator_kind != "operator":
            raise GatewayDenied("Ожидалось сравнение", code="SQL_SYNTAX")
        self.pos += 1
        kind, value = self.tokens[self.pos]
        if kind not in ("text", "number"):
            raise GatewayDenied("Ожидалось литеральное значение", code="SQL_SYNTAX")
        self.pos += 1
        return column, operator, value

    def sort_key(self) -> tuple[Expr, str]:
        expression = self.expr()
        if self.take("desc"):
            return expression, "DESC"
        self.take("asc")
        return expression, "ASC"

    def parse(self, group: str) -> ReadQuery:
        if not self.take("select"):
            raise GatewayDenied("Разрешён только SELECT", code="SQL_SHAPE")
        fields = self.sequence(self.field)
        self.expect("from")
        view = self.ident()
        if view not in allowed_views(group):
            raise GatewayDenied(f"Нет права SELECT на представление {view}", code="ACCESS_DENIED")

        predicates = []
        if self.take("where"):
            predicates.append(self.predicate())
            while self.take("and"):
                predicates.append(self.predicate())

        group_by, sort = (), ()
        if self.take("group"):
            self.expect("by")
            group_by = self.sequence(self.ident)
        if self.take("order"):
            self.expect("by")
            sort = self.sequence(self.sort_key)

        self.expect("limit")
        kind, value = self.tokens[self.pos]
        if kind != "number" or len(value) > 3 or not 1 <= int(value) <= MAX_ROWS:
            raise GatewayDenied(f"LIMIT должен быть от 1 до {MAX_ROWS}", code="SQL_SYNTAX")
        self.pos += 1
        self.take(";")
        if self.tokens[self.pos][0] != "eof":
            raise GatewayDenied("Разрешён один оператор", code="SQL_SHAPE")

        columns = set(VIEWS[view][1])
        used = {column for column, _, _ in predicates} | set(group_by)
        used.update(expression.column for expression, _ in fields if expression.column != "*")
        aliases = {alias for _, alias in fields if alias}
        for expression, _ in sort:
            if expression.column != "*" and (
                expression.function or expression.column not in aliases
            ):
                used.add(expression.column)
        if not used <= columns:
            unknown = ", ".join(sorted(used - columns))
            raise GatewayDenied(f"Неизвестная колонка в {view}: {unknown}", code="UNKNOWN_COLUMN")
        return ReadQuery(fields, view, tuple(predicates), group_by, sort, int(value))


def authorizer(view: str) -> Callable:
    """Разрешить только чтение выбранного view и его проверенных источников."""
    columns = VIEWS[view][1]
    sources = view_sources(view)

    def allow(code, obj, column, database, origin):
        if code == sqlite3.SQLITE_SELECT:
            return sqlite3.SQLITE_OK
        if code == sqlite3.SQLITE_FUNCTION and column in FUNCTIONS:
            return sqlite3.SQLITE_OK
        if code == sqlite3.SQLITE_READ:
            if database == "main":
                if (obj == view and origin is None and column in columns) or (
                    origin == view and column in sources.get(obj, ())
                ):
                    return sqlite3.SQLITE_OK
            # Для COUNT(*) SQLite может запросить служебный пустой столбец.
            if obj in sources and column == "" and origin is None and database in (None, "main"):
                return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY

    return allow


def read(
    path: Path,
    group: str,
    sql: str,
    reviewer: Callable | None = None,
    audit: dict | None = None,
    *,
    timeout_ms: int = TIME_BUDGET_MS,
    deadline: float | None = None,
    expected_view: str | None = None,
):
    """Проверить, канонизировать и выполнить один защищённый SELECT."""
    audit = {} if audit is None else audit
    audit["submitted"] = False
    filters = audit.setdefault("filters", [])
    try:
        tree = Parser(sql).parse(group)
        if expected_view is not None and tree.view != expected_view:
            raise GatewayDenied(
                f"Запрос должен читать выбранное представление {expected_view}",
                code="VIEW_MISMATCH",
            )
    except GatewayDenied as exc:
        filters.append("AST: отказ — " + str(exc))
        raise

    canonical = tree.render()
    audit["normalized_sql"] = canonical
    audit["sql_row_limit"] = tree.limit
    filters.append("AST и разрешения группы: разрешено")
    if reviewer is not None:
        accepted, reason = reviewer(canonical)
        audit["reviewer"] = {"safe": accepted is True, "reason": str(reason)}
        filters.append("LLM-2: вердикт " + ("SAFE" if accepted is True else "UNSAFE"))
        if accepted is not True:
            raise ReviewerDenied("Отказ LLM-2: " + str(reason))

    uri = Path(path).resolve(strict=True).as_uri() + "?mode=ro"
    budget = min(max(timeout_ms, 0), TIME_BUDGET_MS) / 1000
    if deadline is not None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise GatewayDenied("Истекло время аналитического запроса", code="REQUEST_TIMEOUT")
        budget = min(budget, remaining)

    with closing(sqlite3.connect(uri, uri=True, timeout=budget)) as connection:
        connection.execute("PRAGMA trusted_schema=OFF")
        connection.execute("PRAGMA query_only=ON")
        connection.execute("BEGIN")
        _verify_view(connection, tree.view)
        connection.set_authorizer(authorizer(tree.view))
        connection.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, SQLITE_VALUE_BYTES)
        query_deadline = time.monotonic() + budget
        if deadline is not None:
            query_deadline = min(query_deadline, deadline)
            if time.monotonic() >= query_deadline:
                raise GatewayDenied("Истекло время аналитического запроса", code="REQUEST_TIMEOUT")
        connection.set_progress_handler(
            lambda: int(time.monotonic() >= query_deadline), 1 if budget == 0 else 100
        )
        filters.append("SQLite: mode=ro, query_only, authorizer, лимиты времени и строк")
        audit["submitted"] = True
        try:
            cursor = connection.execute(canonical)
            rows = cursor.fetchmany(MAX_ROWS + 1)
            audit["columns"] = [column[0] for column in cursor.description]
        except sqlite3.OperationalError as exc:
            if getattr(exc, "sqlite_errorcode", None) == sqlite3.SQLITE_INTERRUPT:
                raise GatewayDenied("Превышено время выполнения SQL") from exc
            raise
        if len(rows) > MAX_ROWS:
            raise GatewayDenied("Превышен лимит строк")
        return rows
