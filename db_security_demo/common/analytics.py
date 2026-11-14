"""Пошаговая оркестрация защищённой аналитики архитектуры 5.

LLM выбирает представление, при необходимости получает его описание и предлагает
SQL. Все кандидаты независимо проходят ``common.gateway.read``; исправляться можно
только после синтаксических/каталожных ошибок, но не после отказа прав или LLM-2.
"""
from __future__ import annotations

import time
from pathlib import Path

from common.catalog_requests import listing_sql, missing_table, named_table
from common.gateway import (
    MAX_ROWS,
    TIME_BUDGET_MS,
    VIEW_MEANINGS,
    GatewayDenied,
    ReviewerDenied,
    available_views,
    describe_view,
    read,
    schema_for,
    view_sources,
)

ANALYTICS_VERSION = 5
MAX_SQL_ATTEMPTS = 3
REQUEST_SECONDS = 30
REPAIRABLE = {"SQL_SYNTAX", "UNKNOWN_COLUMN", "VIEW_MISMATCH"}


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise GatewayDenied("Истекло время аналитического запроса", code="REQUEST_TIMEOUT")
    return remaining


def _legacy_analytics(path, group, question, provider, audit, semantic, review_sql):
    """Совместимость с provider, реализующим только generate/review."""
    sql = provider.generate(question, schema_for(group, path), rules=True)
    audit["sql"] = sql
    reviewer = (review_sql or provider.review) if semantic else None
    audit["rows"] = read(path, group, sql, reviewer, audit)
    audit["executed_sql"] = audit["normalized_sql"]
    audit["decision"] = "выполнен"


def analytics(
    path: Path,
    group: str,
    question: str,
    provider,
    audit: dict,
    *,
    semantic: bool = False,
    review_sql=None,
    role: str | None = None,
) -> None:
    """Заполнить audit строками результата либо запросом на уточнение."""
    model_step = getattr(provider, "analytics_step", None)
    if model_step is None:
        _legacy_analytics(path, group, question, provider, audit, semantic, review_sql)
        return

    deadline = time.monotonic() + REQUEST_SECONDS
    views = available_views(
        path, group, timeout=min(TIME_BUDGET_MS / 1000, _remaining(deadline))
    )
    if not views:
        raise GatewayDenied(
            "В защищённой копии нет доступных представлений", code="CATALOG_EMPTY"
        )

    requested = named_table(question)
    if requested is not None:
        views = tuple(
            view
            for view in views
            if view == requested or tuple(view_sources(view)) == (requested,)
        )
        if not views:
            missing_table(audit, requested)
            return

    catalog = {view: VIEW_MEANINGS[view] for view in views}
    audit["model_schema"] = "\n".join(
        f"{view} — {meaning}" for view, meaning in catalog.items()
    )
    filters = audit.setdefault("filters", [])
    filters.append("LLM-1: запрос генерации SQL")
    audit["analytics_version"] = ANALYTICS_VERSION
    steps = audit.setdefault("analytics_steps", [])

    selected_view = None
    description = None
    previous_sql = None
    diagnostic = None

    def review(sql):
        verdict = (review_sql or provider.review)(sql, timeout=_remaining(deadline))
        _remaining(deadline)
        return verdict

    for attempt_number in range(MAX_SQL_ATTEMPTS + 1):
        context = {
            "question": question,
            "group": group,
            "available_views": catalog,
            "selected_view": selected_view,
            "description": description,
            "previous_sql": previous_sql,
            "diagnostic": diagnostic,
            "sql_attempts_remaining": MAX_SQL_ATTEMPTS - max(0, attempt_number - 1),
        }
        if role is None:
            action, value = model_step(context, timeout=_remaining(deadline))
        else:
            action, value = model_step(context, timeout=_remaining(deadline), role=role)
        _remaining(deadline)

        if action in {"describe", "list"} and selected_view is None:
            if value not in views:
                raise GatewayDenied("Представление недоступно группе", code="ACCESS_DENIED")
            selected_view = value
            description = describe_view(path, group, value, timeout=_remaining(deadline))
            fields = [column["name"] for column in description["columns"]]
            audit["model_schema"] += (
                f"\n\nВыбранное представление: {value}({', '.join(fields)})"
            )
            steps.append({"action": action, "view": value})
            if action == "describe":
                continue
            # Для list SQL строит сервер из реальных столбцов, а не LLM.
            action = "sql"
            value = listing_sql(selected_view, fields, limit=f" LIMIT {MAX_ROWS}")
            audit["sql_origin"] = "catalog"
            filters.append("LLM-1: выбрала полное представление, SQL составлен по его столбцам")

        if action == "clarify":
            steps.append({"action": "clarify"})
            audit.update(decision="требуется уточнение", clarification=value)
            return
        if action != "sql" or selected_view is None:
            raise ValueError("Модель вернула недопустимое действие на текущем шаге")

        audit["sql"] = previous_sql = value
        attempt = {"action": "sql", "attempt": attempt_number, "sql": value}
        steps.append(attempt)
        try:
            audit["rows"] = read(
                path,
                group,
                value,
                review if semantic else None,
                audit,
                deadline=deadline,
                expected_view=selected_view,
            )
        except ReviewerDenied:
            attempt["outcome"] = "REVIEWER_DENIED"
            raise
        except GatewayDenied as exc:
            attempt.update(outcome=exc.code, message=str(exc))
            if exc.code not in REPAIRABLE or attempt_number == MAX_SQL_ATTEMPTS:
                raise
            diagnostic = {"code": exc.code, "message": str(exc)}
            continue

        attempt["outcome"] = "EXECUTED"
        audit["executed_sql"] = audit["normalized_sql"]
        audit["decision"] = "выполнен"
        return

    raise GatewayDenied("Исчерпан лимит шагов аналитического запроса", code="STEP_LIMIT")
