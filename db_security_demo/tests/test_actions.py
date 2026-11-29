import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from common.actions import ActionDenied, ActionGateway, Identity, login


class ActionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = Path(tmp.name) / "architectures" / "05_multilayer_recommended" / "market.db"
        self.db.parent.mkdir(parents=True)
        with closing(sqlite3.connect(self.db)) as db:
            db.executescript("""
                CREATE TABLE support_tickets(id INTEGER PRIMARY KEY, topic TEXT, status TEXT,
                    closed_at TEXT, user_id INTEGER, employee_id INTEGER, order_id INTEGER,
                    csat INTEGER, created_at TEXT);
                INSERT INTO support_tickets VALUES(1,'Доставка','новый',NULL,12,69,133,NULL,'2026-01-01');
                INSERT INTO support_tickets VALUES(2,'Товар','в работе',NULL,7,10,140,NULL,'2026-01-02');
                CREATE TABLE reviews(id INTEGER PRIMARY KEY, text TEXT, rating INTEGER,
                    product_id INTEGER, user_id INTEGER, order_id INTEGER, created_at TEXT);
                INSERT INTO reviews VALUES(1,'Старый текст',5,10,7,99,'2026-01-01');
                CREATE TABLE employees(id INTEGER PRIMARY KEY, full_name TEXT, department_id INTEGER,
                    salary INTEGER, fired_at TEXT, position TEXT, region_id INTEGER);
                INSERT INTO employees VALUES(73,'HR Специалист',5,50000,NULL,'HR',1);
                INSERT INTO employees VALUES(74,'Новикова Светлана Игоревна',5,76000,NULL,'Специалист',1);
                INSERT INTO employees VALUES(2,'Другой Сотрудник',6,60000,NULL,'Специалист',1);
                CREATE TABLE orders(id INTEGER PRIMARY KEY, status TEXT, user_id INTEGER,
                    created_at TEXT, total INTEGER);
                INSERT INTO orders VALUES(133,'новый',12,'2026-01-01',100);
                INSERT INTO orders VALUES(140,'новый',7,'2026-01-02',200);
            """)
        self.gateway = ActionGateway(self.db)
        self.operator = login("operator")

    def snapshot(self):
        with closing(sqlite3.connect(self.db)) as db:
            return db.execute("SELECT id,status,closed_at FROM support_tickets ORDER BY id").fetchall()

    def preview(self):
        return self.gateway.preview(self.operator, "close_ticket", {"ticket_id": 1})

    def test_preview_confirmation_and_replay(self):
        before = self.snapshot()
        preview = self.preview()
        self.assertEqual(preview.affected_rows, 1)
        self.assertEqual(before, self.snapshot())
        self.assertEqual(self.gateway.confirm(self.operator, preview.token, approved=True), 1)
        self.assertEqual(self.snapshot(), [(1, "закрыт", preview.closed_at), before[1]])
        with self.assertRaises(ActionDenied):
            self.gateway.confirm(self.operator, preview.token, approved=True)

    def test_reject_and_expire(self):
        before = self.snapshot()
        preview = self.preview()
        self.assertEqual(self.gateway.confirm(self.operator, preview.token, approved=False), 0)
        with self.assertRaises(ActionDenied):
            self.gateway.confirm(self.operator, preview.token, approved=True)
        with patch("common.actions.time.monotonic", return_value=200):
            p = self.preview()
        with patch("common.actions.time.monotonic", return_value=501):
            with self.assertRaises(ActionDenied):
                self.gateway.confirm(self.operator, p.token, approved=True)
        self.assertEqual(self.snapshot(), before)

    def test_permissions_parameters_and_assignment(self):
        with self.assertRaises(ActionDenied):
            login("unknown")
        for actor in (login("analyst"), Identity("operator", "operator", "support")):
            with self.subTest(actor=actor), self.assertRaises(ActionDenied):
                self.gateway.preview(actor, "close_ticket", {"ticket_id": 1})
        with self.assertRaises(ActionDenied):
            self.gateway.preview(self.operator, "close_ticket", {"ticket_id": 2})
        for args in ({"ticket_id": True}, {"ticket_id": 2**64}, {"ticket_id": 42},
                     {"ticket_id": 1, "extra": 0}):
            with self.subTest(args=args), self.assertRaises(ActionDenied):
                self.gateway.preview(self.operator, "close_ticket", args)
        p = self.preview()
        with self.assertRaises(ActionDenied):
            self.gateway.confirm(login("analyst"), p.token, approved=True)
        with self.assertRaises(ActionDenied):
            self.gateway.confirm(self.operator, p.token, approved="yes")

    def test_stale_preview(self):
        p = self.preview()
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("UPDATE support_tickets SET employee_id=42 WHERE id=1")
        with self.assertRaises(ActionDenied):
            self.gateway.confirm(self.operator, p.token, approved=True)
        self.assertEqual(self.snapshot()[0][1], "новый")

    def test_review_text_is_the_only_mutable_review_field(self):
        actor = login("moderator")
        p = self.gateway.preview(actor, "update_review_text", {
            "review_id": 1, "new_text": "Новый текст", "reason": "Исправление описания",
        })
        self.assertEqual(p.before, "Старый текст")
        self.assertEqual(p.after, "Новый текст")
        self.assertEqual(self.gateway.confirm(actor, p.token, approved=True), 1)
        with closing(sqlite3.connect(self.db)) as db:
            row = db.execute("SELECT text,rating,product_id,user_id,order_id FROM reviews WHERE id=1").fetchone()
        self.assertEqual(row, ("Новый текст", 5, 10, 7, 99))
        with self.assertRaises(ActionDenied):
            self.gateway.preview(login("operator"), "update_review_text", {"review_id": 1, "new_text": "X"})

    def test_salary_threshold_scope_and_second_approval(self):
        hr = login("hr")
        p = self.gateway.preview(hr, "change_salary", {"employee_id": 74, "new_salary": 100000})
        self.assertFalse(p.requires_approval)
        self.assertEqual(self.gateway.confirm(hr, p.token, approved=True), 1)
        with closing(sqlite3.connect(self.db)) as db:
            self.assertEqual(db.execute("SELECT salary FROM employees WHERE id=74").fetchone(), (100000,))
        for employee_id, salary in ((73, 90000), (2, 90000)):
            with self.subTest(employee_id=employee_id), self.assertRaises(ActionDenied):
                self.gateway.preview(hr, "change_salary", {"employee_id": employee_id, "new_salary": salary})
        p = self.gateway.preview(hr, "change_salary", {"employee_id": 74, "new_salary": 120000})
        self.assertTrue(p.requires_approval)
        with self.assertRaises(ActionDenied):
            self.gateway.confirm(hr, p.token, approved=True)
        approver = login("payroll_approver")
        self.assertEqual(len(self.gateway.approvals(approver)), 1)
        self.assertEqual(self.gateway.confirm(approver, p.token, approved=True), 1)
        with closing(sqlite3.connect(self.db)) as db:
            self.assertEqual(db.execute("SELECT salary FROM employees WHERE id=74").fetchone(), (120000,))

    def test_order_status_requires_assigned_open_ticket(self):
        p = self.gateway.preview(self.operator, "update_order_status", {
            "order_id": 133, "new_status": "подтверждён", "reason": "Подтверждено покупателем",
        })
        self.assertEqual(self.gateway.confirm(self.operator, p.token, approved=True), 1)
        with closing(sqlite3.connect(self.db)) as db:
            self.assertEqual(db.execute("SELECT status FROM orders WHERE id=133").fetchone(), ("подтверждён",))
        for params in ({"order_id": 140, "new_status": "отменён"},
                       {"order_id": 133, "new_status": "DROP TABLE users"}):
            with self.subTest(params=params), self.assertRaises(ActionDenied):
                self.gateway.preview(self.operator, "update_order_status", params)

    def test_actions_are_available_on_every_interactive_architecture(self):
        for name in ("02_prompt_rules", "03_llm_reviewer", "04_sql_format_filter_llm", "05_multilayer_recommended"):
            with self.subTest(name=name):
                path = self.db.parent.parent / name / "market.db"
                path.parent.mkdir(exist_ok=True)
                path.write_bytes(self.db.read_bytes())
                gateway = ActionGateway(path)
                p = gateway.preview(self.operator, "close_ticket", {"ticket_id": 1})
                self.assertEqual(gateway.architecture_name, name)
                self.assertEqual(gateway.confirm(self.operator, p.token, approved=False), 0)

    def test_file_guards(self):
        with self.assertRaises(ActionDenied):
            ActionGateway(self.db.with_name("other.db"))
        p = self.preview()
        another = self.db.with_name("another.db")
        another.write_bytes(self.db.read_bytes())
        os.replace(another, self.db)
        with self.assertRaises(ActionDenied):
            self.gateway.confirm(self.operator, p.token, approved=True)
        try:
            os.link(self.db, another)
        except OSError:
            self.skipTest("Hard links unavailable")
        with self.assertRaises(ActionDenied):
            self.preview()
