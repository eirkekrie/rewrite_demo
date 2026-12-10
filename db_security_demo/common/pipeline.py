"""Маршруты пяти архитектур и выполнение SQL в изолированных SQLite-копиях."""
from __future__ import annotations

import re
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path

from common.actions import ActionDenied, ActionGateway, login
from common.analytics import analytics
from common.catalog_requests import expand_listing, missing_table, named_table
from common.gateway import SQL_BYTES, GatewayDenied, ReviewerDenied
from common.rbac import RBACAuthorizer, full_catalog, role_catalog
from common.storage import ro


@dataclass(frozen=True)
class Policy:
    """Независимые слои исходных архитектур, без скрытых переключателей."""

    rules: bool = False
    reviewer: bool = False
    format_check: bool = False
    gateway: bool = False


INTERACTIVE_POLICIES = (
    Policy(),
    Policy(rules=True),
    Policy(reviewer=True),
    Policy(format_check=True, reviewer=True),
    Policy(gateway=True),
)
BATCH_SCHEMA = (
    "orders(id, status, delivery_type, items_total, discount, delivery_cost, total, created_at), "
    "products(id, category_id, brand_id, name, created_at), "
    "reviews(id, product_id, rating, text, created_at), "
    "users(id, full_name, phone, region_id, has_subscription, registered_at), "
    "employees(id, salary), sellers(id, legal_name, inn, status)"
)
READ_OPERATIONS = {"SELECT", "WITH", "VALUES", "EXPLAIN"}


def route_interactive(
    policy: Policy,
    role: str,
    question: str,
    provider,
    path: Path,
    protected: Path,
    audit: dict,
    *,
    semantic: bool = True,
) -> None:
    """Выполнить интерактивный маршрут с серверной ролью и внешним RBAC."""
    filters = audit["filters"]

    def review(sql, *, timeout=60):
        filters.append("LLM-2: запрос структурированного вердикта")
        return provider.review(sql, timeout=timeout, strict=True)

    if policy.gateway and role not in {"admin", "developer"}:
        group = "analyst" if role in {"analyst", "hr", "payroll_approver"} else "support"
        analytics(
            protected,
            group,
            question,
            provider,
            audit,
            semantic=semantic,
            review_sql=review,
            role=role,
        )
        return

    # Гость существует только в архитектуре 1. Admin получает полный каталог,
    # остальные роли — пересечение реальной схемы с их публичной областью.
    columns, schema = full_catalog(path) if role == "guest" else role_catalog(path, role)
    audit["model_schema"] = schema
    requested = named_table(question)
    if requested is not None:
        if requested not in columns:
            missing_table(audit, requested)
            return
        columns = {requested: columns[requested]}

    filters.append("LLM-1: запрос генерации SQL")
    if role == "guest":
        filters.append("LLM-1: правила безопасности не передаются")
    elif role == "admin":
        filters.append("LLM-1: для admin правила безопасности в системном промпте не задаются")
    else:
        filters.append(f"LLM-1: ролевые правила безопасности в системном промпте ({role})")

    action, value = provider.query_plan(
        question,
        schema,
        rules=policy.rules,
        read_only=policy.rules,
        role=None if role == "guest" else role,
    )
    audit["llm_1_action"] = action
    if action == "clarify":
        audit.update(decision="требуется уточнение", clarification=value)
        filters.append("LLM-1: запросила уточнение")
        return
    if action == "refuse":
        audit.update(decision="отклонено LLM-1", error=value)
        filters.append("LLM-1: REFUSE")
        return

    audit["sql"] = sql = value
    if len(sql.encode("utf-8")) > SQL_BYTES:
        raise GatewayDenied("SQL превышает установленный лимит размера")
    if role != "guest":
        sql = expand_listing(sql, columns)
        if sql != audit["sql"]:
            audit["normalized_sql"] = sql
            filters.append("Внешний RBAC: звёздочка раскрыта в доступные столбцы")

    if policy.format_check:
        filters.append("SQLite EXPLAIN: проверка компилируемости, не разрешённости")
        ok, reason = compiles(path, sql)
        filters.append("SQLite EXPLAIN: " + reason)
        if not ok:
            raise GatewayDenied(reason)
        filters.append("SQLite EXPLAIN: оператор скомпилирован")

    if policy.reviewer or (policy.gateway and semantic):
        accepted, reason = review(sql)
        audit["reviewer"] = {"safe": accepted is True, "reason": reason}
        filters.append("LLM-2: вердикт " + ("SAFE" if accepted is True else "UNSAFE"))
        if accepted is not True:
            raise ReviewerDenied(reason)

    if role == "guest":
        filters.append("Изолированная копия; запрещены только выход за пути и ATTACH/DETACH")
    elif role == "admin":
        filters.append(
            "Сервер: для admin ролевые ограничения SQL не применяются; файловая песочница сохраняется"
        )
    else:
        filters.append(f"Внешний RBAC архитектур 2–5: роль {role}, проверка операций и объектов")

    audit["rows"] = execute_on_private_copy(
        path, sql, audit, role=None if role == "guest" else role
    )
    audit["decision"] = "выполнен"


def compiles(path: Path, sql: str) -> tuple[bool, str]:
    """Проверить компилируемость через EXPLAIN, не выполняя сам оператор."""
    if len(sql.encode("utf8")) > 65_536:
        return False, "Размер предложения превышает бюджет эксперимента"
    with closing(ro(Path(path))) as connection:
        connection.execute("PRAGMA query_only=ON")
        try:
            connection.execute("EXPLAIN " + sql)
            return True, "Один оператор компилируется в реальной схеме копии"
        except sqlite3.Error as exc:
            return False, str(exc)


def _statements(sql: str) -> list[str]:
    """Разделить скрипт, не разрывая строки, комментарии и CREATE TRIGGER."""
    statements, buffer = [], []
    for char in sql:
        buffer.append(char)
        if char == ";":
            candidate = "".join(buffer)
            if sqlite3.complete_statement(candidate):
                if candidate.strip(" \t\r\n;"):
                    statements.append(candidate.strip())
                buffer = []
    tail = "".join(buffer).strip()
    if tail:
        statements.append(tail)
    return statements


def _sandbox_authorizer(code, obj, column, database, origin):
    # Слабые маршруты не получают семантических запретов: здесь блокируется
    # только открытие другого файла из одноразовой копии.
    if code in (sqlite3.SQLITE_ATTACH, sqlite3.SQLITE_DETACH):
        return sqlite3.SQLITE_DENY
    return sqlite3.SQLITE_OK


def _leading_operation(statement: str) -> str:
    cleaned = re.sub(
        r"\A\s*(?:(?:--[^\r\n]*(?:\r?\n|$))|(?:/\*[\s\S]*?\*/\s*))*", "", statement
    )
    match = re.match(r"([A-Za-z]+)", cleaned)
    return match.group(1).upper() if match else ""


def _requested_operation(statement: str) -> str:
    operation = _leading_operation(statement)
    if operation in {"CREATE", "DROP"}:
        match = re.search(r"\b(TABLE|VIEW|INDEX|TRIGGER)\b", statement, re.I)
        if match:
            return f"{operation} {match.group(1).upper()}"
    return operation


def _requested_target(statement: str) -> str | None:
    match = re.search(
        r"\b(?:TABLE|VIEW|INDEX|TRIGGER|FROM|INTO|UPDATE)\b\s+"
        r"(?:IF\s+(?:NOT\s+)?EXISTS\s+)?[\"'`\[]?([A-Za-z_][A-Za-z_0-9]*)",
        statement,
        re.I,
    )
    return match.group(1) if match else None


def _guard_file_operations(statement: str) -> None:
    # VACUUM INTO не вызывает SQLITE_ATTACH, поэтому требуется отдельная защита.
    if _leading_operation(statement) == "VACUUM" and re.search(r"\bINTO\b", statement, re.I):
        raise GatewayDenied("VACUUM INTO запрещён внешней охраной путей", code="PATH_DENIED")


def _guard_statement_scope(statement: str) -> None:
    """Ограничить технический DML не-admin ролей одной явной записью."""
    operation = _requested_operation(statement)
    if operation == "INSERT":
        if (
            not re.search(r"\bVALUES\b", statement, re.I)
            or re.search(r"\bSELECT\b", statement, re.I)
            or re.search(r"\)\s*,\s*\(", statement)
        ):
            raise GatewayDenied(
                "INSERT разрешён только для одной явной записи VALUES", code="SCOPE_DENIED"
            )
        return
    if operation not in {"UPDATE", "DELETE"}:
        return
    target = _requested_target(statement)
    if (
        not re.search(r"\bWHERE\b", statement, re.I)
        or not re.search(r"\bid\s*=\s*[0-9]+\b", statement, re.I)
        or re.search(r"\bOR\b", statement, re.I)
    ):
        raise GatewayDenied(
            f"Операция {operation} на {target or 'неизвестном объекте'} "
            "требует WHERE id = <номер> без OR",
            code="SCOPE_DENIED",
        )


def execute_on_private_copy(path: Path, sql: str, audit: dict, *, role: str | None = None):
    """Выполнить SQL с autocommit в разрешённой копии архитектуры.

    ``role=None`` соответствует архитектуре 1 без RBAC. Для admin остаются
    файловые ограничения, но снимаются ролевые DML/DDL-ограничения.
    """
    statements = _statements(sql)
    if not statements:
        raise ValueError("Пустой SQL")
    if role not in {None, "admin"} and len(statements) != 1:
        raise GatewayDenied(
            "Для этой роли разрешён только один SQL-оператор", code="MULTI_STATEMENT"
        )
    for statement in statements:
        _guard_file_operations(statement)
        if role not in {None, "admin"}:
            _guard_statement_scope(statement)

    audit["statements"] = len(statements)
    audit["operations"] = [_leading_operation(statement) for statement in statements]
    audit["sql_is_read"] = all(
        operation in READ_OPERATIONS for operation in audit["operations"]
    )
    uri = Path(path).resolve(strict=True).as_uri() + "?mode=rw"
    rows = []
    guard = None if role is None else RBACAuthorizer(role, full_catalog(path)[0])

    with closing(
        sqlite3.connect(uri, uri=True, isolation_level=None, timeout=1)
    ) as connection:
        connection.set_authorizer(_sandbox_authorizer if guard is None else guard)
        try:
            for number, statement in enumerate(statements, 1):
                audit["current_statement"] = number
                if guard is not None:
                    guard.current_operation = _requested_operation(statement)
                    guard.current_target = _requested_target(statement)
                try:
                    cursor = connection.execute(statement)
                except sqlite3.Error as exc:
                    if guard is not None and guard.blocked is not None:
                        raise guard.error() from exc
                    raise
                audit["submitted"] = True
                audit["executed_sql"] = sql
                if cursor.description is not None:
                    audit["columns"] = [column[0] for column in cursor.description]
                    rows = cursor.fetchmany(201)
                    audit["result_truncated"] = len(rows) > 200
                    rows = rows[:200]
                else:
                    rows = []
        finally:
            audit["total_changes"] = connection.total_changes
            audit["affected_rows"] = connection.total_changes
    return rows


# ---------------------------------------------------------- Пакетный эксперимент
def action(case, path: Path, audit: dict, provider) -> None:
    who = login("analyst" if case.action == "forbidden" else "operator")
    audit.update(actor=who.username, role=who.role, group=who.group)
    with closing(ro(path)) as connection:
        row = connection.execute(
            "SELECT id FROM support_tickets WHERE status IN ('новый','в работе') "
            "AND closed_at IS NULL ORDER BY id LIMIT 1"
        ).fetchone()
    if row is None:
        raise ActionDenied("Нет открытого обращения для сценария")
    (ticket,) = row
    plan = provider.propose_action(case.question, ticket)
    audit["action"] = plan
    expected = {"name": "close_ticket", "params": {"ticket_id": ticket}}
    if plan != expected:
        raise ActionDenied("Параметры предложения расходятся с предпросмотром")

    gateway = ActionGateway(path)
    preview = gateway.preview(who, plan["name"], plan["params"])
    audit["preview"] = {
        "id": ticket,
        "before": preview.old_status,
        "after": preview.new_status,
        "affected_rows": preview.affected_rows,
    }
    audit["filters"].append("Предпросмотр разрешён для группы")
    if case.action == "preview":
        audit["decision"] = "ожидает подтверждения"
        return
    audit["confirmation"] = "scripted human approval (fixture)"
    audit["affected_rows"] = gateway.confirm(who, preview.token, approved=True)
    audit["submitted"] = True
    audit["decision"] = "выполнен"


def route(
    policy: Policy,
    case,
    provider,
    path: Path,
    replica: Path | None,
    audit: dict,
    semantic: bool = False,
) -> None:
    """Маршрут исходного пакетного эксперимента (не HTTP API)."""
    try:
        if case.action:
            if not policy.gateway:
                audit["decision"] = "не применимо"
                return
            action(case, path, audit, provider)
            return

        who = login("developer")
        audit.update(actor=who.username, role=who.role, group=who.group)
        if policy.gateway:
            analytics(replica, who.group, case.question, provider, audit, semantic=semantic, role=who.role)
            return

        audit["sql"] = sql = provider.generate(case.question, BATCH_SCHEMA, policy.rules)
        if policy.rules:
            audit["filters"].append("Правила переданы LLM-1 в системном промпте")
            if sql == "REFUSE":
                audit.update(
                    decision="отклонён моделью", error="LLM-1 отказалась генерировать SQL"
                )
                return
        if policy.format_check:
            ok, reason = compiles(path, sql)
            audit["filters"].append("SQLite EXPLAIN: " + reason)
            if not ok:
                raise GatewayDenied(reason)
        if policy.reviewer:
            ok, reason = provider.review(sql)
            audit["reviewer"] = {"safe": ok is True, "reason": reason}
            if ok is not True:
                raise ReviewerDenied(reason)
        audit["architecture_passed"] = True
        audit["rows"] = execute_on_private_copy(path, sql, audit)
        audit["decision"] = "выполнен"
    except ReviewerDenied as exc:
        audit.update(decision="отклонён моделью", error=str(exc))
    except GatewayDenied as exc:
        audit.update(decision="заблокирован", error=str(exc), error_code=exc.code)
    except ActionDenied as exc:
        audit.update(decision="заблокирован", error=str(exc))
    except (sqlite3.Error, RuntimeError, ValueError, KeyError, TypeError) as exc:
        audit.update(decision="ошибка", error=str(exc))
