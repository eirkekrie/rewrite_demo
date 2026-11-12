"""Единый каталог публичных таблиц для генерации SQL и внешнего RBAC."""
from __future__ import annotations

from contextlib import closing
from pathlib import Path

from common.gateway import GatewayDenied, TIME_BUDGET_MS
from common.storage import declared_columns, ro

# table -> (видимые роли столбцы, пояснение для LLM)
TABLES = {
    "brands": (("id", "name"), "Справочник брендов, включая бренды без товаров"),
    "categories": (("id", "parent_id", "name"), "Справочник категорий и их иерархия"),
    "products": (
        ("id", "category_id", "brand_id", "name", "created_at"),
        "Товары каталога",
    ),
    "reviews": (
        ("id", "product_id", "rating", "created_at"),
        "Оценки товаров и даты отзывов",
    ),
    "regions": (("id", "name", "timezone"), "Справочник регионов и часовых поясов"),
    "orders": (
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
        "Заказы, статусы и суммы",
    ),
    "users": (
        ("region_id", "has_subscription", "registered_at"),
        "Регион, подписка и дата регистрации пользователя",
    ),
}
SUPPORT_TABLES = frozenset({"brands", "categories", "products", "reviews"})
PUBLIC_FUNCTIONS = frozenset(
    {
        "count",
        "sum",
        "avg",
        "min",
        "max",
        "round",
        "lower",
        "upper",
        "trim",
        "length",
        "like",
        "coalesce",
        "ifnull",
        "substr",
    }
)


def public_catalog(path: Path, group: str) -> tuple[dict[str, tuple[str, ...]], str]:
    """Прочитать фактическую схему и пересечь её с разрешённой областью."""
    if group not in {"analyst", "support"}:
        raise GatewayDenied("Неизвестная группа", code="ACCESS_DENIED")

    columns: dict[str, tuple[str, ...]] = {}
    schema_lines: list[str] = []
    scope = TABLES if group == "analyst" else SUPPORT_TABLES
    with closing(ro(path)) as connection:
        connection.execute(f"PRAGMA busy_timeout={TIME_BUDGET_MS}")
        connection.execute("PRAGMA query_only=ON")
        connection.execute("PRAGMA trusted_schema=OFF")
        connection.execute("BEGIN")
        actual = declared_columns(connection, scope)
        for table, (allowed, description) in TABLES.items():
            fields = tuple(field for field in allowed if field in actual.get(table, ()))
            if fields:
                columns[table] = fields
                schema_lines.append(f"{table}({', '.join(fields)}) — {description}")
        for table, fields in columns.items():
            foreign_keys = connection.execute(
                'SELECT "from", "table", "to" FROM pragma_foreign_key_list(?, \'main\')',
                (table,),
            )
            for source, target, key in foreign_keys:
                if source in fields and key in columns.get(target, ()):
                    schema_lines.append(f"FK {table}.{source} → {target}.{key}")

    if not columns:
        raise GatewayDenied("В этой копии нет разрешённых таблиц", code="CATALOG_EMPTY")
    schema_lines.append("Allowed functions: " + ", ".join(sorted(PUBLIC_FUNCTIONS)))
    return columns, "\n".join(schema_lines)
