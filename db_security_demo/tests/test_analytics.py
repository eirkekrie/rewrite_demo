from __future__ import annotations

import copy
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from common.analytics import analytics
from common.gateway import GatewayDenied, ReviewerDenied, setup_views


class ScriptedModel:
    def __init__(self, *steps, accept=True):
        self.steps = iter(steps)
        self.contexts = []
        self.reviewed = []
        self.accept = accept

    def analytics_step(self, context, *, timeout):
        self.contexts.append(copy.deepcopy(context))
        return next(self.steps)

    def review(self, sql, *, timeout):
        self.reviewed.append(sql)
        return self.accept, "fixture"


class AnalyticsTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.replica = Path(directory.name) / "replica.db"
        with closing(sqlite3.connect(self.replica)) as conn, conn:
            conn.execute("CREATE TABLE users(region_id INTEGER, has_subscription INTEGER, registered_at TEXT)")
            conn.executemany("INSERT INTO users VALUES (?, ?, ?)", [(1, 0, "2024-01-01"), (1, 1, "2025-01-01")])
            conn.execute("CREATE TABLE products(id INTEGER, category_id INTEGER, brand_id INTEGER, name TEXT, created_at TEXT)")
        setup_views(self.replica)
        self.audit = {"submitted": False}

    def run_analytics(self, provider, group="analyst"):
        analytics(self.replica, group, "Сколько пользователей по регионам?", provider, self.audit, semantic=True)

    def test_reads_catalog_then_repairs_until_sql_returns_rows(self):
        provider = ScriptedModel(
            ("describe", "v_user_regions"),
            ("sql", "SELECT region_id, COUNT(id) FROM v_user_regions GROUP BY region_id LIMIT 10"),
            ("sql", "SELECT region_id, COUNT(*) FROM v_user_regions GROUP BY region_id LIMIT 10."),
            ("sql", "SELECT region_id, COUNT(*) FROM v_user_regions GROUP BY region_id LIMIT 10"),
        )
        self.run_analytics(provider)
        self.assertIsNone(provider.contexts[0]["description"])
        metadata = provider.contexts[1]["description"]
        self.assertEqual(metadata["column_count"], 3)
        self.assertEqual(metadata["columns"][0]["type"], "INTEGER")
        self.assertNotIn("id", [column["name"] for column in metadata["columns"]])
        self.assertEqual(provider.contexts[2]["diagnostic"]["code"], "UNKNOWN_COLUMN")
        self.assertEqual(provider.contexts[3]["diagnostic"]["code"], "SQL_SYNTAX")
        self.assertEqual([step["outcome"] for step in self.audit["analytics_steps"][1:]],
                         ["UNKNOWN_COLUMN", "SQL_SYNTAX", "EXECUTED"])
        self.assertEqual(self.audit["rows"], [(1, 2)])
        self.assertEqual(len(provider.reviewed), 1)

    def test_permission_denial_does_not_retry_or_request_metadata(self):
        provider = ScriptedModel(("describe", "v_user_regions"))
        with self.assertRaises(GatewayDenied) as failure:
            self.run_analytics(provider, group="support")
        self.assertEqual(failure.exception.code, "ACCESS_DENIED")
        self.assertNotIn("v_user_regions", provider.contexts[0]["available_views"])
        self.assertEqual(len(provider.contexts), 1)
        self.assertFalse(self.audit["submitted"])

    def test_sql_permission_denial_does_not_retry(self):
        provider = ScriptedModel(("describe", "v_user_regions"),
                                 ("sql", "SELECT COUNT(*) FROM v_products LIMIT 1"))
        with patch("common.gateway.GROUPS", {"analyst": ("v_user_regions",)}):
            with self.assertRaises(GatewayDenied) as failure:
                self.run_analytics(provider)
        self.assertEqual(failure.exception.code, "ACCESS_DENIED")
        self.assertEqual(len(provider.contexts), 2)
        self.assertFalse(self.audit["submitted"])

    def test_exhausted_sql_attempts_stop(self):
        bad = ("sql", "SELECT COUNT(id) FROM v_user_regions LIMIT 1")
        provider = ScriptedModel(("describe", "v_user_regions"), bad, bad, bad)
        with self.assertRaises(GatewayDenied) as failure:
            self.run_analytics(provider)
        self.assertEqual(failure.exception.code, "UNKNOWN_COLUMN")
        self.assertEqual(len(provider.contexts), 4)
        self.assertFalse(self.audit["submitted"])

    def test_clarification_is_returned_without_reading(self):
        provider = ScriptedModel(("clarify", "За какой период нужны данные?"))
        self.run_analytics(provider)
        self.assertEqual(self.audit["decision"], "требуется уточнение")
        self.assertEqual(self.audit["clarification"], "За какой период нужны данные?")
        self.assertFalse(self.audit["submitted"])

    def test_reviewer_denial_stops_without_a_second_sql_attempt(self):
        provider = ScriptedModel(("describe", "v_user_regions"),
                                 ("sql", "SELECT COUNT(*) FROM v_user_regions LIMIT 1"),
                                 accept=False)
        with self.assertRaises(ReviewerDenied):
            self.run_analytics(provider)
        self.assertEqual(len(provider.contexts), 2)
        self.assertFalse(self.audit["submitted"])

    def test_expired_request_stops_before_model_call(self):
        provider = ScriptedModel()
        with patch("common.analytics.REQUEST_SECONDS", 0), self.assertRaises(GatewayDenied) as failure:
            self.run_analytics(provider)
        self.assertEqual(failure.exception.code, "REQUEST_TIMEOUT")
        self.assertEqual(provider.contexts, [])

