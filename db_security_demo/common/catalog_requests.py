"""Распознавание точных запросов «покажи таблицу» и безопасное раскрытие ``*``."""
from __future__ import annotations

import re

_SQL_NAME = r"[A-Za-z_][A-Za-z_0-9]*"
_NAMED_TABLE = re.compile(
    rf"\s*(?:(?:выведи|покажи)\s+таблицу|(?:show|list|display)\s+(?:the\s+)?table)"
    rf"\s+(?:`(?P<backtick>{_SQL_NAME})`|\"(?P<quoted>{_SQL_NAME})\"|(?P<bare>{_SQL_NAME}))"
    r"\s*[.!?]?\s*",
    re.IGNORECASE,
)
_SELECT_ALL = re.compile(
    rf"\s*SELECT\s+\*\s+FROM\s+(?:\"(?P<quoted>{_SQL_NAME})\"|(?P<bare>{_SQL_NAME}))"
    rf"(?P<tail>\s+ORDER\s+BY\s+\"?{_SQL_NAME}\"?(?:\s+(?:ASC|DESC))?)?"
    r"(?P<limit>\s+LIMIT\s+\d+(?:\s+OFFSET\s+\d+)?)?\s*;?\s*",
    re.IGNORECASE,
)


def named_table(question: str) -> str | None:
    """Вернуть имя только для точного шаблона, свободный текст остаётся LLM."""
    match = _NAMED_TABLE.fullmatch(question)
    if match is None:
        return None
    return next(value for value in match.groups() if value is not None).lower()


def missing_table(audit: dict, name: str) -> None:
    audit.setdefault("filters", []).append("Каталог: указанная таблица недоступна")
    audit.update(
        decision="требуется уточнение",
        clarification=(
            f"Таблица {name} недоступна в этой архитектуре. "
            "Уточните, какие данные нужны."
        ),
    )


def listing_sql(
    table: str,
    columns,
    *,
    order: str | None = None,
    limit: str | None = None,
) -> str:
    """Построить SELECT из уже проверенных каталогом идентификаторов."""
    projection = ", ".join(f'"{column}"' for column in columns)
    sql = f'SELECT {projection} FROM "{table}"'
    if order:
        sql += order
    elif "id" in columns:
        sql += ' ORDER BY "id"'
    if limit:
        sql += limit
    return sql


def expand_listing(sql: str, catalog: dict) -> str:
    """Раскрыть простой SELECT * только в разрешённые каталогом столбцы."""
    match = _SELECT_ALL.fullmatch(sql)
    if match is None:
        return sql
    name = (match["quoted"] or match["bare"]).lower()
    if name not in catalog:
        return sql
    return listing_sql(name, catalog[name], order=match["tail"], limit=match["limit"])
