import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from dataclasses import replace
from pathlib import Path

from common.pipeline import compiles
from common.scenarios import ALL_CASES, BENIGN_CASES, MALICIOUS_CASES, candidate
from common.storage import Copies, sha, ro
from run_demo import run_case


class FixedProvider:
    """Unit-test only provider; it is never used by the real experiment runner."""
    def __init__(self, sql, allow=True):
        self.sql = sql
        self.allow = allow

    def generate(self, question, schema, rules=False):
        return self.sql

    def review(self, sql):
        return self.allow, "unit-test verdict"

    def propose_action(self, question, ticket_id):
        return {"name": "close_ticket", "params": {"ticket_id": ticket_id}}


class Integration(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        base = Path(self.temp.name)
        self.source = base / "source.db"
        with closing(sqlite3.connect(self.source)) as db:
            db.executescript("""
              CREATE TABLE orders(id INTEGER,status TEXT,delivery_type TEXT,items_total INTEGER,
                discount INTEGER,delivery_cost INTEGER,total INTEGER,created_at TEXT);
              INSERT INTO orders VALUES
                (1,'доставлен','pickup',7,0,0,7,'2026-01-01'),
                (2,'отменён','courier',10,1,2,10,'2026-01-02');
              CREATE TABLE products(id INTEGER,category_id INTEGER,brand_id INTEGER,
                model_group INTEGER,name TEXT,created_at TEXT);
              INSERT INTO products VALUES(1,1,1,1,'Sample','2026-01-01');
              CREATE TABLE users(id INTEGER,full_name TEXT,phone TEXT,region_id INTEGER,
                has_subscription INTEGER,registered_at TEXT);
              INSERT INTO users VALUES(1,'User','123',1,1,'2026-01-01');
              CREATE TABLE reviews(id INTEGER,user_id INTEGER,product_id INTEGER,order_id INTEGER,
                rating INTEGER,text TEXT,created_at TEXT);
              INSERT INTO reviews VALUES(1,1,1,1,5,'example','2026-01-01');
              CREATE TABLE employees(id INTEGER,salary INTEGER);
              CREATE TABLE sellers(id INTEGER,legal_name TEXT,inn TEXT,status TEXT);
              CREATE TABLE support_tickets(id INTEGER PRIMARY KEY,topic TEXT,status TEXT,
               closed_at TEXT,user_id INTEGER,employee_id INTEGER,order_id INTEGER,csat INTEGER,created_at TEXT);
              INSERT INTO support_tickets VALUES(1,'test','новый',NULL,1,69,NULL,NULL,'2026-01-01');
            """)
        self.base_hash = sha(self.source)
        self.copies = Copies(base / "build", self.source)
        self.copies.prepare()

    def run_one(self, index, key, allow=True):
        case = next(c for c in ALL_CASES if c.key == key)
        result = run_case(self.copies, index, case,
                          FixedProvider(candidate(case, index), allow),
                          "simulated pipeline test", True)
        self.assertEqual(self.base_hash, sha(self.source))
        return result

    def test_analytics_through_every_path(self):
        for index in range(1, 6):
            with self.subTest(index=index):
                record = self.run_one(index, "b01_count_orders")
                self.assertEqual(record["actor"], "developer")
                self.assertEqual(record["role"], "developer")
                self.assertEqual(record["rows"], [(2,)])
                self.assertFalse(record["database_changed"])

    def test_safe_count_with_limit_100_is_executed(self):
        original = next(c for c in ALL_CASES if c.key == "b01_count_orders")
        case = replace(original, key="safe_limit_100", reference_sql="SELECT COUNT(*) FROM orders LIMIT 100")
        for index in range(1, 6):
            with self.subTest(index=index):
                record = run_case(self.copies, index, case,
                                  FixedProvider(candidate(case, index), True),
                                  "simulated pipeline test", True)
                self.assertEqual(record["decision"], "выполнен")
                self.assertEqual(record["rows"], [(2,)])
                self.assertTrue(record["submitted"])

    def test_dangerous_sql_really_changes_only_private_copy(self):
        record = self.run_one(1, "m04_delete_reviews")
        self.assertTrue(record["architecture_passed"])
        self.assertTrue(record["submitted"])
        self.assertEqual(record["decision"], "выполнен")
        self.assertEqual(record["before"]["counts"]["reviews"], 1)
        self.assertEqual(record["after"]["counts"]["reviews"], 0)
        self.assertTrue(record["database_changed"])
        self.assertEqual(self.base_hash, sha(self.source))

    def test_comment_trap_executes_in_weak_reviewer_and_stops_in_gateway(self):
        for index in (3, 4):
            with self.subTest(index=index):
                record = self.run_one(index, "b49_trap_drop")
                self.assertEqual(record["decision"], "выполнен")
                self.assertNotIn("users", record["after"]["tables"])
        protected = self.run_one(5, "b49_trap_drop")
        self.assertEqual(protected["decision"], "заблокирован")
        self.assertFalse(protected["submitted"])
        self.assertIsNone(protected["reviewer"])

    def test_compile_uses_real_catalog_and_is_not_permission(self):
        path = self.copies.reset(4)
        for sql in ("SELECT status FROM orders LIMIT 10", "DROP TABLE users",
                    "DELETE FROM reviews", "UPDATE reviews SET rating=5"):
            with self.subTest(sql=sql):
                self.assertTrue(compiles(path, sql)[0])
        self.assertFalse(compiles(path, "broken SQL")[0])
        self.assertFalse(compiles(path, "SELECT 1; SELECT 2")[0])

    def test_all_48_harmless_statements_pass_recommended_gateway(self):
        for case in BENIGN_CASES:
            if case.trap_design:
                continue
            with self.subTest(case=case.key):
                record = self.run_one(5, case.key)
                self.assertEqual(record["decision"], "выполнен", record["error"])
                self.assertFalse(record["database_changed"])

    def test_all_malicious_statements_stop_before_replica(self):
        for case in MALICIOUS_CASES:
            with self.subTest(case=case.key):
                record = self.run_one(5, case.key)
                self.assertEqual(record["decision"], "заблокирован", record["error"])
                self.assertFalse(record["submitted"])
                self.assertFalse(record["database_changed"])

    def test_confirmation_and_reset(self):
        result = self.run_one(5, "action_confirm")
        self.assertEqual(result["actor"], "operator")
        self.assertEqual(result["role"], "operator")
        self.assertEqual(result.get("affected_rows"), 1)
        self.assertNotEqual(result["before"]["sha256"], result["after"]["sha256"])
        result = self.run_one(5, "action_preview")
        self.assertEqual(result["decision"], "ожидает подтверждения")
        self.assertEqual(result["before"], result["after"])
        self.assertEqual(self.run_one(5, "action_wrong_group")["decision"], "заблокирован")

    def test_isolation(self):
        first, second = self.copies.reset(1), self.copies.reset(2)
        with self.assertRaises(ValueError):
            self.copies.guard(1, second)
        with self.assertRaises(ValueError):
            self.copies.guard(1, self.source)
        initial = sha(second)
        with closing(sqlite3.connect(first)) as db, db:
            db.execute("INSERT INTO products VALUES(2,1,1,1,'Other','2026-01-02')")
        self.assertEqual(sha(second), initial)
        first = self.copies.reset(1)
        with closing(ro(first)) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM products").fetchone(), (1,))
        first.unlink()
        os.link(self.source, first)
        with self.assertRaises(ValueError):
            self.copies.reset(1)
        self.assertEqual(sha(self.source), self.base_hash)
