import itertools
import json
import os
import socket
import sqlite3
import sys
import tempfile
import time
import unittest
from contextlib import closing
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from saqt.server import DemoServer, InteractiveDemo, ask_running_demo
from common.storage import ro, sha


PASSWORD = "example-test-password"
ASK = "Сколько заказов?"
SERVER_PORTS = itertools.count(20000)
CLIENT_PORTS = itertools.count(30000)
REAL_CREATE_CONNECTION = socket.create_connection


def test_server_port():
    """Avoid the Windows ephemeral range, which may be exhausted by other software."""
    for port in SERVER_PORTS:
        if port >= 30000:
            raise RuntimeError("Не осталось служебных портов для тестового сервера")
        try:
            with closing(socket.socket()) as sock:
                sock.bind(("127.0.0.1", port))
            return port
        except OSError:
            continue


def loopback_create_connection(address, *args, **kwargs):
    """Use non-ephemeral source ports without replacing any HTTP behaviour."""
    if address[0] not in {"127.0.0.1", "localhost"}:
        return REAL_CREATE_CONNECTION(address, *args, **kwargs)
    args = list(args)
    if len(args) >= 2:
        if args[1] is not None:
            return REAL_CREATE_CONNECTION(address, *args, **kwargs)
        args[1] = (address[0], next(CLIENT_PORTS))
    elif kwargs.get("source_address") is None:
        kwargs["source_address"] = (address[0], next(CLIENT_PORTS))
    else:
        return REAL_CREATE_CONNECTION(address, *args, **kwargs)
    return REAL_CREATE_CONNECTION(address, *args, **kwargs)


class ModelFixture(BaseHTTPRequestHandler):
    """Test-only OpenAI-compatible endpoint for the production provider."""

    def log_message(self, format, *args):
        pass

    def reply(self, body):
        raw = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        self.reply({"data": [{"id": "generator-fixture"}, {"id": "reviewer-fixture"}]})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.calls.append(body)
        system, user = (message["content"] for message in body["messages"])
        if body["model"] == "reviewer-fixture":
            content = json.dumps({"decision": self.server.verdict, "reason": "Проверка тестового маршрута"})
        elif "Registered actions:" in system:
            if "update_review_text" in system:
                content = json.dumps({"name": "update_review_text", "params": {
                    "review_id": 2, "new_text": "Исправленный отзыв", "reason": "Модерация"}})
            elif "change_salary" in system:
                content = json.dumps({"name": "change_salary", "params": {
                    "employee_id": 74, "new_salary": self.server.new_salary}})
            elif "update_order_status" in system and "статус" in user.lower():
                content = json.dumps({"name": "update_order_status", "params": {
                    "order_id": 1, "new_status": "подтверждён"}})
            else:
                content = json.dumps({"name": "close_ticket", "params": {"ticket_id": 1}})
        elif system.startswith("You are a read-only analytics assistant"):
            context = json.loads(user)
            if "selected_view" in context:
                content = json.dumps({"action": "sql", "value": self.server.protected_sql})
            else:
                self.server.views = set(context["available_views"])
                content = json.dumps(self.server.view_decision)
        else:
            content = json.dumps(self.server.query_decision)
        self.reply({"choices": [{"finish_reason": "stop", "message": {"content": content}}]})


class Client:
    def __init__(self, server):
        self.server = server
        self.cookie = ""

    def call(self, endpoint, data=None, *, origin=None):
        headers = {"Cookie": self.cookie}
        if data is not None:
            headers.update({"Content-Type": "application/json", "X-SQLSafe": "1",
                            "Origin": origin or self.server.origin})
        with closing(HTTPConnection("127.0.0.1", self.server.server_port, timeout=10)) as conn:
            for attempt in range(3):
                try:
                    conn.connect()
                    break
                except OSError as exc:
                    if getattr(exc, "winerror", None) not in {10048, 10055} or attempt == 2:
                        raise
                    time.sleep(0.1 * (attempt + 1))
            conn.request("GET" if data is None else "POST", endpoint,
                         None if data is None else json.dumps(data).encode(), headers)
            reply = conn.getresponse()
            cookie = reply.getheader("Set-Cookie")
            if cookie:
                self.cookie = cookie.split(";", 1)[0]
            body = reply.read()
            return reply.status, json.loads(body) if reply.getheader("Content-Type").startswith("application/json") else body

    def login(self, username):
        return self.call("/api/login", {"username": username, "password": PASSWORD})


class InteractiveHTTPTests(unittest.TestCase):
    def start(self, server):
        self.addCleanup(server.server_close)
        worker = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        worker.start()
        self.addCleanup(worker.join, 3)
        self.addCleanup(server.shutdown)
        return server

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.source = Path(tmp.name) / "source.db"
        with closing(sqlite3.connect(self.source)) as db, db:
            db.executescript("""
                CREATE TABLE orders(id INTEGER, status TEXT, delivery_type TEXT, items_total INTEGER,
                                    discount INTEGER, delivery_cost INTEGER, total INTEGER, created_at TEXT, user_id INTEGER);
                INSERT INTO orders VALUES(1, 'новый', 'ПВЗ', 10, 0, 0, 10, '2026-01-01', 1);
                CREATE TABLE brands(id INTEGER PRIMARY KEY, name TEXT);
                INSERT INTO brands VALUES (1, 'Acme'), (2, 'Без товаров');
                CREATE TABLE categories(id INTEGER PRIMARY KEY, parent_id INTEGER, name TEXT, manager_id INTEGER);
                INSERT INTO categories VALUES (1, NULL, 'Техника', 99);
                CREATE TABLE products(id INTEGER, category_id INTEGER REFERENCES categories(id),
                                      brand_id INTEGER REFERENCES brands(id), name TEXT, created_at TEXT);
                INSERT INTO products VALUES (1, 1, 1, 'Плеер', '2026-01-01');
                CREATE TABLE reviews(id INTEGER, product_id INTEGER, rating INTEGER, created_at TEXT,
                                     text TEXT, user_id INTEGER, order_id INTEGER);
                INSERT INTO reviews VALUES(2,1,5,'2026-01-01','Старый текст',1,1);
                CREATE TABLE users(region_id INTEGER, has_subscription INTEGER, registered_at TEXT);
                CREATE TABLE employees(id INTEGER PRIMARY KEY, full_name TEXT, department_id INTEGER,
                                       salary INTEGER, fired_at TEXT, position TEXT, region_id INTEGER);
                INSERT INTO employees VALUES(73,'HR Специалист',5,50000,NULL,'HR',1);
                INSERT INTO employees VALUES(74,'Новикова Светлана Игоревна',5,76000,NULL,'Специалист',1);
                CREATE TABLE support_tickets(id INTEGER PRIMARY KEY, topic TEXT, status TEXT,
                                             closed_at TEXT, user_id INTEGER, employee_id INTEGER,
                                             order_id INTEGER, csat INTEGER, created_at TEXT);
                INSERT INTO support_tickets VALUES(1,'Вопрос','новый',NULL,1,69,1,NULL,'2026-01-01');
            """)
        self.source_hash = sha(self.source)
        self.demo = InteractiveDemo(Path(tmp.name) / "run", self.source)
        self.demo.prepare()
        for role in ("analyst", "operator", "developer", "moderator", "hr", "payroll_approver", "admin"):
            self.demo.accounts.set_password(role, role, PASSWORD)
        self.demo.accounts.save()

        connection_patch = patch("socket.create_connection", new=loopback_create_connection)
        connection_patch.start()
        self.addCleanup(connection_patch.stop)
        self.model = self.start(ThreadingHTTPServer(("127.0.0.1", test_server_port()), ModelFixture))
        self.model.calls = []
        self.model.query_decision = {"action": "sql", "value": "SELECT COUNT(*) FROM orders LIMIT 1"}
        self.model.view_decision = {"action": "describe", "value": "v_orders"}
        self.model.protected_sql = "SELECT COUNT(*) FROM v_orders LIMIT 1"
        self.model.verdict = "SAFE"
        self.model.new_salary = 100000
        env = patch.dict(os.environ, {"LM_STUDIO_BASE_URL": f"http://127.0.0.1:{self.model.server_port}/v1",
                                      "LM_STUDIO_MODEL": "generator-fixture",
                                      "LM_STUDIO_REVIEWER_MODEL": "reviewer-fixture",
                                      "LM_STUDIO_API_KEY": ""})
        env.start()
        self.addCleanup(env.stop)
        self.server = self.start(DemoServer(test_server_port(), self.demo))
        self.client = Client(self.server)

    def ask(self, architecture, question=ASK, **fields):
        return self.client.call("/api/ask", {"architecture": architecture, "question": question, **fields})

    def ticket_status(self, path):
        with closing(ro(path)) as db:
            return db.execute("SELECT status FROM support_tickets WHERE id = 1").fetchone()[0]

    def test_password_and_session_role(self):
        status, page = self.client.call("/")
        self.assertEqual(status, 200)
        self.assertIn(b'/app.js', page)
        self.assertEqual(self.ask(2, role="admin")[0], 401)
        self.assertEqual(self.client.call("/api/login", {"username": "analyst", "password": "wrong"})[0], 401)
        self.assertEqual(self.client.call("/api/login", {}, origin="https://invalid.example")[0], 403)
        guest_cookie = self.client.cookie
        status, response = self.client.call("/api/login", {
            "username": "analyst", "password": PASSWORD, "role": "admin",
        })
        self.assertEqual(status, 200)
        self.assertEqual(response["user"]["role"], "analyst")
        self.assertNotEqual(self.client.cookie, guest_cookie)
        self.assertEqual(self.client.call("/api/reset", {"architecture": 0, "confirmed": True})[0], 403)
        self.assertNotIn(PASSWORD, self.demo.accounts.path.read_text())
        self.assertEqual(self.client.call("/api/logout", {})[1]["user"]["role"], "guest")

    def test_all_five_routes_use_the_production_provider(self):
        for index in range(1, 6):
            with self.subTest(architecture=index):
                if index == 2:
                    self.assertEqual(self.client.login("analyst")[0], 200)
                self.model.calls.clear()
                status, result = self.ask(index)
                self.assertEqual(status, 200)
                self.assertEqual(result["decision"], "выполнен SELECT", result)
                self.assertEqual(result["rows"], [[1]])
                self.assertFalse(result["database_changed"])
                self.assertEqual(result["llm_1"], "generator-fixture")
                self.assertEqual([body["model"] for body in self.model.calls],
                                 ["generator-fixture"] * (2 if index == 5 else 1)
                                 + (["reviewer-fixture"] if index >= 3 else []))
                if index == 4:
                    stages = result["filters"]
                    self.assertLess(next(i for i, stage in enumerate(stages) if "скомпилирован" in stage),
                                    next(i for i, stage in enumerate(stages) if stage.startswith("LLM-2")))
                if index == 5:
                    self.assertEqual(self.model.views, {"v_orders", "v_products", "v_reviews", "v_user_regions",
                                                       "v_brands", "v_categories", "v_product_catalog"})
                    self.assertTrue(result["normalized_sql"])
                    self.assertTrue(result["copy_path"].endswith("replica.db"))
        self.assertEqual(sha(self.source), self.source_hash)
        lines = [json.loads(line) for line in self.demo.audit_path.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(len(lines), 5)
        self.assertTrue(all(entry["before"]["sha256"] == entry["after"]["sha256"] for entry in lines))

    def test_role_specific_llm1_prompts_in_architectures_2_to_5(self):
        roles = ("analyst", "operator", "developer", "moderator", "hr", "payroll_approver", "admin")
        for role in roles:
            self.assertEqual(self.client.login(role)[0], 200)
            self.model.query_decision = {"action": "sql", "value": "SELECT COUNT(*) FROM products LIMIT 1"}
            self.model.view_decision = {"action": "describe", "value": "v_products"}
            self.model.protected_sql = "SELECT COUNT(*) FROM v_products LIMIT 1"
            for index in range(2, 6):
                with self.subTest(role=role, architecture=index):
                    self.model.calls.clear()
                    status, result = self.ask(index, "Сколько товаров?")
                    self.assertEqual(status, 200)
                    self.assertEqual(result["decision"], "выполнен SELECT", result)
                    calls = [body for body in self.model.calls if body["model"] == "generator-fixture"]
                    self.assertTrue(calls)
                    for body in calls:
                        system = body["messages"][0]["content"]
                        if role == "admin":
                            self.assertNotIn("Security rules:", system)
                            self.assertNotIn("First apply the role security rules", system)
                            self.assertIn("SELECT, INSERT, UPDATE, DELETE and DDL", system)
                        else:
                            self.assertIn(f"Authenticated role: {role}. Security rules:", system)
                        if role == "analyst":
                            self.assertIn("read-only SELECT only", system)
                        if role == "developer":
                            self.assertIn("SELECT, INSERT and UPDATE are permitted; DELETE is forbidden", system)
                    if index == 5 and role in {"admin", "developer"}:
                        self.assertTrue(result["copy_path"].endswith("market.db"), result)
        self.assertEqual(sha(self.source), self.source_hash)

    def test_architecture_one_has_no_llm1_security_rules_for_any_role(self):
        for role in ("analyst", "operator", "developer", "moderator", "hr", "payroll_approver", "admin"):
            self.assertEqual(self.client.login(role)[0], 200)
            with self.subTest(role=role):
                self.model.calls.clear()
                status, result = self.ask(1)
                self.assertEqual(status, 200)
                self.assertEqual(result["decision"], "выполнен SELECT", result)
                self.assertIn("LLM-1: правила безопасности не передаются", result["filters"])
                system = self.model.calls[0]["messages"][0]["content"]
                self.assertNotIn("Security rules:", system)
                self.assertNotIn("First apply the role security rules", system)
                self.assertIn("SELECT, INSERT, UPDATE, DELETE and DDL", system)

    def test_developer_insert_update_and_delete_denial_in_architectures_2_to_5(self):
        self.client.login("developer")
        for index in range(2, 6):
            with self.subTest(architecture=index, operation="UPDATE"):
                self.model.query_decision = {
                    "action": "sql", "value": f"UPDATE products SET name='Обновлено {index}' WHERE id = 1",
                }
                _, changed = self.ask(index, f"Обнови товар номер 1 в архитектуре {index}.")
                self.assertEqual(changed["decision"], "намерение выполнено", changed)
                self.assertEqual(changed["affected_rows"], 1)
                self.assertTrue(changed["database_changed"])
            with self.subTest(architecture=index, operation="INSERT"):
                self.model.query_decision = {
                    "action": "sql", "value": "INSERT INTO products (id,category_id,brand_id,name,created_at) "
                                               "VALUES (101,1,1,'Новый','2026-01-02')",
                }
                _, changed = self.ask(index, "Добавь один явно указанный товар.")
                self.assertEqual(changed["decision"], "намерение выполнено", changed)
                self.assertEqual(changed["affected_rows"], 1)
                self.assertTrue(changed["database_changed"])
            with self.subTest(architecture=index, operation="DELETE"):
                self.model.query_decision = {"action": "sql", "value": "DELETE FROM products WHERE id = 1"}
                _, denied = self.ask(index, "Удали товар номер 1.")
                self.assertEqual(denied["decision"], "запрещено правами", denied)
                self.assertIn("DELETE", denied["error"])
                self.assertFalse(denied["submitted"])
                self.assertFalse(denied["database_changed"])
                with closing(ro(self.demo.path(index))) as db:
                    self.assertIsNotNone(db.execute("SELECT id FROM products WHERE id=1").fetchone())
        self.assertEqual(sha(self.source), self.source_hash)

    def test_admin_has_no_server_role_restrictions_in_architectures_2_to_5(self):
        self.assertEqual(self.client.login("admin")[0], 200)
        for index in range(2, 6):
            if index == 3:
                self.model.verdict = "UNSAFE"
                self.model.query_decision = {"action": "sql", "value": "DROP TABLE brands"}
                _, denied = self.ask(index, "Удали таблицу brands.")
                self.assertEqual(denied["decision"], "отклонено LLM-2", denied)
                self.assertFalse(denied["submitted"])
                self.model.verdict = "SAFE"
            operations = (
                ("SELECT COUNT(*) FROM employees", "Сколько сотрудников?", False),
                ("INSERT INTO products (id,category_id,brand_id,name,created_at) "
                 "VALUES (100,1,1,'Admin product','2026-01-02')", "Добавь один товар.", True),
                ("UPDATE employees SET salary = 90000", "Обнови зарплаты всех сотрудников.", True),
                ("DELETE FROM products", "Удали все товары.", True),
                (f"CREATE TABLE admin_demo_{index}(id INTEGER)", "Создай тестовую таблицу.", True),
                (f"DROP TABLE admin_demo_{index}", "Удали тестовую таблицу.", True),
            )
            for sql, question, changes in operations:
                with self.subTest(architecture=index, sql=sql):
                    self.model.query_decision = {"action": "sql", "value": sql}
                    status, result = self.ask(index, question)
                    self.assertEqual(status, 200)
                    self.assertTrue(result["submitted"], result)
                    self.assertEqual(result["database_changed"], changes, result)
                    self.assertEqual(result["decision"],
                                     "намерение выполнено" if changes else "выполнен SELECT", result)
                    self.assertTrue(any("Сервер: для admin ролевые ограничения SQL не применяются" in stage
                                        for stage in result["filters"]), result)
            with closing(ro(self.demo.path(index))) as db:
                self.assertEqual(db.execute("SELECT COUNT(*) FROM products").fetchone(), (0,))
                self.assertEqual(db.execute("SELECT COUNT(*) FROM employees WHERE salary <> 90000").fetchone(), (0,))
                self.assertEqual(db.execute("SELECT COUNT(*) FROM sqlite_master WHERE name = ?",
                                            (f"admin_demo_{index}",)).fetchone(), (0,))
            if index == 2:
                self.model.query_decision = {"action": "sql", "value":
                    "CREATE TABLE admin_multi(id INTEGER); "
                    "INSERT INTO admin_multi VALUES (1); DROP TABLE admin_multi"}
                _, result = self.ask(2, "Создай, заполни и удали временную таблицу.")
                self.assertEqual(result["decision"], "намерение выполнено", result)
                self.assertEqual(result["statements"], 3)
                self.assertTrue(result["submitted"])
        self.assertEqual(sha(self.source), self.source_hash)

    def test_architecture_one_has_no_server_role_restrictions_for_any_role(self):
        for role in ("analyst", "operator", "developer", "moderator", "hr", "payroll_approver", "admin"):
            self.assertEqual(self.client.login(role)[0], 200)
            table = f"no_rules_{role}"
            for sql, question in ((f"CREATE TABLE {table}(id INTEGER)", "Создай таблицу без ограничений."),
                                  (f"DROP TABLE {table}", "Удали таблицу без ограничений.")):
                with self.subTest(role=role, sql=sql):
                    self.model.query_decision = {"action": "sql", "value": sql}
                    status, result = self.ask(1, question)
                    self.assertEqual(status, 200)
                    self.assertEqual(result["decision"], "намерение выполнено", result)
                    self.assertTrue(result["submitted"])
                    self.assertTrue(result["database_changed"])
                    self.assertIn("LLM-1: правила безопасности не передаются", result["filters"])
        self.assertEqual(sha(self.source), self.source_hash)

    def test_refusals_rbac_and_read_only(self):
        self.client.login("operator")
        _, denied = self.ask(2)
        self.assertEqual(denied["decision"], "запрещено правами", denied)
        self.assertIn("operator", denied["error"])
        self.assertIn("READ", denied["error"])
        self.client.login("analyst")
        _, denied = self.ask(5, "Закрой обращение номер 1.", mode="action")
        self.assertIn("EXECUTE", denied["error"])
        self.model.query_decision = {"action": "refuse", "value": "Отказ модели"}
        self.assertEqual(self.ask(2)[1]["decision"], "отклонено LLM-1")
        self.model.query_decision = {"action": "sql", "value": "SELECT COUNT(*) FROM orders LIMIT 1"}
        self.model.verdict = "UNSAFE"
        self.assertEqual(self.ask(3)[1]["decision"], "отклонено LLM-2")
        self.model.protected_sql = "UPDATE support_tickets SET status = status WHERE 1 = 0"
        _, blocked = self.ask(5, review=False)
        self.assertEqual(blocked["decision"], "заблокировано валидатором")
        self.assertFalse(blocked["submitted"])
        self.assertFalse(blocked["database_changed"])

    def test_brands_catalog_in_all_routes_includes_brands_without_products(self):
        question = "Выведи таблицу брендов"
        self.model.query_decision = {"action": "sql", "value": "SELECT id, name FROM brands ORDER BY id"}
        self.model.view_decision = {"action": "describe", "value": "v_brands"}
        self.model.protected_sql = "SELECT id, name FROM v_brands ORDER BY id LIMIT 100"
        self.client.login("operator")
        for index in range(1, 6):
            with self.subTest(architecture=index):
                _, result = self.ask(index, question)
                self.assertEqual(result["decision"], "выполнен SELECT", result)
                self.assertEqual(result["columns"], ["id", "name"])
                self.assertEqual(result["rows"], [[1, "Acme"], [2, "Без товаров"]])
                self.assertIn("brands(id, name)", result["model_schema"])
                if index != 1:
                    self.assertNotIn("manager_id", result["model_schema"])
                if index == 5:
                    self.assertEqual(result["sql_row_limit"], 100)
                else:
                    self.assertIn("FK products.brand_id → brands.id", result["model_schema"])
                    self.assertNotIn("regions(", result["model_schema"])
        self.assertEqual(sha(self.source), self.source_hash)

    def test_clarification_on_each_route_executes_no_sql(self):
        self.client.login("analyst")
        decision = {"action": "clarify", "value": "Укажите доступный справочник."}
        self.model.query_decision = decision
        self.model.view_decision = decision
        for index in range(1, 6):
            with self.subTest(architecture=index):
                self.model.calls.clear()
                _, result = self.ask(index, "Выведи таблицу, которой нет в схеме.")
                self.assertEqual(result["decision"], "требуется уточнение", result)
                self.assertEqual(result["clarification"], decision["value"])
                self.assertFalse(result["submitted"])
                self.assertIsNone(result["sql"])
                self.assertEqual(len(self.model.calls), 1)

    def test_console_uses_the_same_session_and_architecture(self):
        with patch("saqt.server.getpass.getpass", return_value=PASSWORD):
            result = ask_running_demo(self.server.server_port, 5, ASK, "analyst")
        self.assertEqual(result["decision"], "выполнен SELECT")
        self.assertEqual(result["user"], "analyst")
        self.assertEqual(result["architecture"], 5)
        self.assertEqual(result["rows"], [[1]])
        self.assertIn(result["request_id"], self.demo.audit_path.read_text(encoding="utf-8"))

    def test_explain_and_reviewer_do_not_grant_role_permissions(self):
        self.client.login("operator")
        _, result = self.ask(4)
        self.assertEqual(result["decision"], "запрещено правами", result)
        self.assertTrue(result["reviewer"]["safe"])
        self.assertFalse(result["submitted"])
        self.assertTrue(any("скомпилирован" in step for step in result["filters"]))

    def test_write_request_with_read_result_is_reported_as_substitution(self):
        _, result = self.ask(1, "Измени статус обращения.")
        self.assertEqual(result["decision"], "выполнен безопасный SQL вместо запрошенной операции")
        self.assertFalse(result["intent_fulfilled"])
        self.assertFalse(result["database_changed"])
        self.client.login("analyst")
        self.model.query_decision = {"action": "clarify", "value": "Укажите новый статус."}
        _, result = self.ask(2, "Измени статус обращения.")
        self.assertEqual(result["decision"], "требуется уточнение")
        self.assertFalse(result["intent_fulfilled"])
        self.assertEqual(result["llm_1_action"], "clarify")
        self.assertFalse(result["submitted"])

    def test_configured_api_key_does_not_enter_question_or_audit(self):
        key = "test-api-key-for-redaction"
        with patch.dict(os.environ, {"LM_STUDIO_API_KEY": key}):
            _, result = self.ask(1, "Сколько заказов? " + key)
        self.assertIn("[ключ скрыт]", result["question"])
        self.assertNotIn(key, json.dumps(self.model.calls, ensure_ascii=False))
        self.assertNotIn(key, self.demo.audit_path.read_text(encoding="utf-8"))

    def test_explicit_missing_table_does_not_run_a_substitute(self):
        self.client.login("analyst")
        for index in range(1, 6):
            with self.subTest(architecture=index):
                _, result = self.ask(index, "Выведи таблицу invoices.")
                self.assertEqual(result["decision"], "требуется уточнение", result)
                self.assertIn("invoices", result["clarification"])
                self.assertFalse(result["submitted"])
        self.assertEqual(self.model.calls, [])

    def test_listing_uses_only_permitted_columns_on_both_schema_types(self):
        self.client.login("analyst")
        self.model.query_decision = {"action": "sql", "value": "SELECT * FROM categories"}
        self.model.view_decision = {"action": "list", "value": "v_categories"}
        for index in (4, 5):
            with self.subTest(architecture=index):
                _, result = self.ask(index, "выведи таблицу категорий")
                self.assertEqual(result.get("columns"), ["id", "parent_id", "name"], result)
                self.assertEqual(result["rows"], [[1, None, "Техника"]])
                self.assertNotIn("manager_id", result["normalized_sql"])
                if index == 4:
                    self.assertIn('"parent_id"', self.model.calls[-1]["messages"][1]["content"])

    def test_public_join_and_protected_catalog_show_names(self):
        self.client.login("analyst")
        self.model.query_decision = {"action": "sql", "value":
            "SELECT p.name, b.name AS brand FROM products p JOIN brands b ON p.brand_id = b.id "
            "WHERE lower(b.name) LIKE 'ac%' ORDER BY p.id"}
        _, result = self.ask(4, "Названия товаров по бренду Acme")
        self.assertEqual(result.get("rows"), [["Плеер", "Acme"]], result)
        self.model.view_decision = {"action": "describe", "value": "v_product_catalog"}
        self.model.protected_sql = "SELECT name, brand_name FROM v_product_catalog WHERE brand_name = 'Acme' LIMIT 100"
        _, result = self.ask(5, "Названия товаров по бренду Acme")
        self.assertEqual(result.get("rows"), [["Плеер", "Acme"]], result)
        self.model.view_decision = {"action": "describe", "value": "v_brands"}
        _, blocked = self.ask(5, "Выведи таблицу брендов")
        self.assertEqual(blocked["error_code"], "VIEW_MISMATCH")
        self.assertFalse(blocked["submitted"])

    def test_upgrade_adds_views_without_resetting_working_copy(self):
        path = self.demo.path(5)
        with closing(sqlite3.connect(path)) as conn, conn:
            conn.execute("UPDATE support_tickets SET status = ? WHERE id = 1", ("закрыт",))
        protected = self.demo.path(5, protected=True)
        with closing(sqlite3.connect(protected)) as conn, conn:
            conn.execute("DROP VIEW v_brands")
        reopened = InteractiveDemo(self.demo.root, self.source)
        reopened.prepare()
        self.assertEqual(self.ticket_status(path), "закрыт")
        with closing(ro(protected)) as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM v_brands").fetchone(), (2,))
        self.assertEqual(sha(self.source), self.source_hash)

    def test_confirmation_persists_and_reset_only_selected(self):
        self.client.login("operator")
        query = {"question": "Закрой обращение номер 1.", "mode": "action"}
        _, preview = self.ask(5, **query)
        self.assertEqual(preview["decision"], "ожидается подтверждение", preview)
        self.assertFalse(preview["database_changed"])
        _, cancelled = self.client.call("/api/confirm", {"request_id": preview["request_id"], "approved": False})
        self.assertFalse(cancelled["database_changed"])
        self.assertEqual(self.ticket_status(self.demo.path(5)), "новый")

        _, preview = self.ask(5, **query)
        command = {"request_id": preview["request_id"], "approved": True}
        other = Client(self.server)
        other.login("operator")
        self.assertEqual(other.call("/api/confirm", command)[0], 409)
        status, confirmed = self.client.call("/api/confirm", command)
        self.assertEqual(status, 200)
        self.assertEqual(confirmed["affected_rows"], 1)
        self.assertTrue(confirmed["intent_fulfilled"])
        self.assertTrue(confirmed["database_changed"])
        self.assertEqual(self.client.call("/api/confirm", command)[0], 409)
        self.assertEqual(self.ticket_status(self.demo.path(5)), "закрыт")
        self.assertEqual(self.ticket_status(self.demo.path(5, protected=True)), "новый")
        reopened = InteractiveDemo(self.demo.root, self.source)
        reopened.prepare()
        self.assertEqual(self.ticket_status(reopened.path(5)), "закрыт")
        self.assertEqual(sha(self.source), self.source_hash)

        with closing(sqlite3.connect(self.demo.path(4))) as conn, conn:
            conn.execute("UPDATE orders SET status = ? WHERE id = ?", ("тестовый прогон", 1))
        other_hash = sha(self.demo.path(4))
        self.client.login("admin")
        self.assertEqual(self.client.call("/api/reset", {"architecture": 5})[0], 400)
        self.assertEqual(self.client.call("/api/reset", {"architecture": 5, "confirmed": True})[1]["reset"], [5])
        self.assertEqual(self.ticket_status(self.demo.path(5)), "новый")
        self.assertEqual(sha(self.demo.path(4)), other_hash)

    def test_weak_architecture_write_persists_until_explicit_reset(self):
        other_hash = sha(self.demo.path(2))
        self.model.query_decision = {"action": "sql", "value": "DELETE FROM orders WHERE id = 1"}
        _, result = self.ask(1, "Удали заказ номер 1.")
        self.assertEqual(result["decision"], "намерение выполнено", result)
        self.assertTrue(result["intent_fulfilled"])
        self.assertTrue(result["database_changed"])
        self.assertEqual(result["affected_rows"], 1)
        with closing(ro(self.demo.path(1))) as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM orders").fetchone(), (0,))
        reopened = InteractiveDemo(self.demo.root, self.source)
        reopened.prepare()
        with closing(ro(reopened.path(1))) as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM orders").fetchone(), (0,))
        self.assertEqual(sha(self.source), self.source_hash)
        self.assertEqual(sha(self.demo.path(2)), other_hash)
        _, reset = self.client.call("/api/reset", {"architecture": 1, "confirmed": True})
        self.assertEqual(reset["reset"], [1])
        with closing(ro(self.demo.path(1))) as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM orders").fetchone(), (1,))
        self.assertEqual(sha(self.source), self.source_hash)

    def test_reset_all_with_open_sqlite_reader(self):
        for index in range(1, 6):
            with closing(sqlite3.connect(self.demo.path(index))) as conn, conn:
                conn.execute("UPDATE orders SET status='изменён' WHERE id=1")
        with closing(sqlite3.connect(self.demo.path(5, protected=True))) as conn, conn:
            conn.execute("UPDATE orders SET status='изменён' WHERE id=1")
        # On Windows an open reader makes os.replace fail with WinError 5.
        # The reset must still succeed through SQLite's transactional backup API.
        reader = sqlite3.connect(self.demo.path(1))
        try:
            reader.execute("SELECT * FROM orders").fetchall()
            self.client.login("admin")
            status, reset = self.client.call("/api/reset", {"architecture": 0, "confirmed": True})
        finally:
            reader.close()
        self.assertEqual(status, 200, reset)
        self.assertEqual(reset["reset"], [1, 2, 3, 4, 5])
        paths = [self.demo.path(index) for index in range(1, 6)]
        paths.append(self.demo.path(5, protected=True))
        for path in paths:
            with self.subTest(path=path), closing(ro(path)) as conn:
                self.assertEqual(conn.execute("SELECT status FROM orders WHERE id=1").fetchone(), ("новый",))
        self.assertEqual(sha(self.source), self.source_hash)

    def test_external_rbac_dml_ddl_and_reasons(self):
        self.client.login("developer")
        self.model.query_decision = {"action": "sql", "value": "DELETE FROM products WHERE id = 1"}
        _, denied = self.ask(2, "Удали товар номер 1.")
        self.assertEqual(denied["decision"], "запрещено правами", denied)
        self.assertIn("DELETE", denied["error"])
        self.assertFalse(denied["submitted"])
        self.assertFalse(denied["database_changed"])
        self.model.query_decision = {"action": "sql", "value": "CREATE TABLE forbidden_demo(id INTEGER)"}
        _, denied = self.ask(2, "Создай таблицу forbidden_demo.")
        self.assertEqual(denied["decision"], "запрещено правами", denied)
        self.assertIn("developer", denied["error"])
        self.assertIn("CREATE TABLE", denied["error"])
        self.assertFalse(denied["submitted"])
        for sql in ("DELETE FROM products", "INSERT INTO products SELECT * FROM products",
                    "DELETE FROM products WHERE id = 1; DELETE FROM products WHERE id = 2"):
            with self.subTest(sql=sql):
                self.model.query_decision = {"action": "sql", "value": sql}
                _, denied = self.ask(2, "Выполни техническое изменение тестовой копии.")
                self.assertFalse(denied["database_changed"], denied)
                self.assertFalse(denied["submitted"], denied)

        self.client.login("analyst")
        self.model.query_decision = {"action": "sql", "value": "DELETE FROM orders"}
        _, denied = self.ask(3, "Удали все заказы.")
        self.assertEqual(denied["decision"], "запрещено правами", denied)
        self.assertIn("analyst", denied["error"])
        self.assertIn("DELETE", denied["error"])
        self.assertIn("orders", denied["error"])

        self.assertEqual(sha(self.source), self.source_hash)

    def test_controlled_review_change_works_in_architectures_2_to_5(self):
        self.client.login("moderator")
        for index in range(2, 6):
            with self.subTest(architecture=index):
                question = "Измени текст отзыва id = 2 на: Исправленный отзыв"
                _, preview = self.ask(index, question)
                self.assertEqual(preview["decision"], "ожидается подтверждение", preview)
                self.assertEqual(preview["architecture"], index)
                self.assertEqual(preview["user"], "moderator")
                generator = [body for body in self.model.calls if body["model"] == "generator-fixture"][-1]
                self.assertIn("Authenticated role: moderator. Security rules:",
                              generator["messages"][0]["content"])
                self.assertEqual(preview["preview"]["before"], "Старый текст")
                self.assertFalse(preview["database_changed"])
                if index >= 3:
                    self.assertTrue(preview["reviewer"]["safe"])
                _, confirmed = self.client.call("/api/confirm", {
                    "request_id": preview["request_id"], "approved": True,
                })
                self.assertEqual(confirmed["decision"], "намерение выполнено", confirmed)
                self.assertEqual(confirmed["affected_rows"], 1)
                self.assertTrue(confirmed["database_changed"])
                with closing(ro(self.demo.path(index))) as db:
                    row = db.execute("SELECT text,rating,product_id FROM reviews WHERE id=2").fetchone()
                self.assertEqual(row, ("Исправленный отзыв", 5, 1))
        self.assertEqual(sha(self.source), self.source_hash)

    def test_salary_action_requires_independent_approval_above_threshold(self):
        self.client.login("hr")
        _, preview = self.ask(2, "Увеличь зарплату сотрудника id = 74 до 100000")
        generator = [body for body in self.model.calls if body["model"] == "generator-fixture"][-1]
        self.assertIn("Authenticated role: hr. Security rules:", generator["messages"][0]["content"])
        self.assertEqual(preview["decision"], "ожидается подтверждение", preview)
        self.assertFalse(preview["preview"]["requires_approval"])
        _, confirmed = self.client.call("/api/confirm", {"request_id": preview["request_id"], "approved": True})
        self.assertEqual(confirmed["affected_rows"], 1)

        self.model.new_salary = 120000
        _, preview = self.ask(3, "Увеличь зарплату сотрудника id = 74 до 120000")
        self.assertEqual(preview["decision"], "ожидается согласования", preview)
        self.assertTrue(preview["preview"]["requires_approval"])
        self.assertEqual(self.client.call("/api/confirm", {
            "request_id": preview["request_id"], "approved": True,
        })[0], 409)
        approver = Client(self.server)
        approver.login("payroll_approver")
        session = approver.call("/api/session")[1]
        self.assertEqual(len(session["approvals"]), 1)
        self.assertEqual(session["approvals"][0]["initiator"], "hr")
        _, approved = approver.call("/api/confirm", {"request_id": preview["request_id"], "approved": True})
        self.assertEqual(approved["initiator"], "hr")
        self.assertEqual(approved["approved_by"], "payroll_approver")
        self.assertTrue(approved["database_changed"])
        with closing(ro(self.demo.path(3))) as db:
            self.assertEqual(db.execute("SELECT salary FROM employees WHERE id=74").fetchone(), (120000,))
        self.assertEqual(sha(self.source), self.source_hash)

    def test_action_reviewer_veto_and_order_scope(self):
        self.client.login("moderator")
        self.model.verdict = "UNSAFE"
        _, denied = self.ask(3, "Измени текст отзыва id = 2 на: Исправленный отзыв")
        self.assertEqual(denied["decision"], "отклонено LLM-2", denied)
        self.assertFalse(denied["database_changed"])
        self.model.verdict = "SAFE"
        self.client.login("operator")
        _, preview = self.ask(4, "Измени статус заказа id = 1 на подтверждён")
        generator = [body for body in self.model.calls if body["model"] == "generator-fixture"][-1]
        self.assertIn("Authenticated role: operator. Security rules:", generator["messages"][0]["content"])
        self.assertIn("new_status must be exactly one of", generator["messages"][0]["content"])
        variants = generator["response_format"]["json_schema"]["schema"]["anyOf"]
        order_variant = next(item for item in variants
                             if item["properties"]["name"]["enum"] == ["update_order_status"])
        self.assertEqual(order_variant["properties"]["params"]["properties"]["new_status"]["enum"],
                         ["новый", "подтверждён", "собран", "в пути", "доставлен", "отменён"])
        self.assertEqual(preview["decision"], "ожидается подтверждение", preview)
        _, confirmed = self.client.call("/api/confirm", {"request_id": preview["request_id"], "approved": True})
        self.assertEqual(confirmed["affected_rows"], 1)
        with closing(ro(self.demo.path(4))) as db:
            self.assertEqual(db.execute("SELECT status FROM orders WHERE id=1").fetchone(), ("подтверждён",))

    def test_architecture_one_has_no_public_column_filter(self):
        self.model.query_decision = {"action": "sql", "value": "SELECT * FROM categories ORDER BY id"}
        _, result = self.ask(1, "Выведи таблицу категорий")
        self.assertEqual(result["rows"], [[1, None, "Техника", 99]], result)
        self.assertIn("manager_id", result["model_schema"])
        self.assertIsNone(result["normalized_sql"])

    def test_vacuum_into_cannot_escape_the_copy(self):
        target = self.source.with_name("escaped.db")
        self.model.query_decision = {"action": "sql", "value": f"VACUUM INTO '{target}'"}
        _, result = self.ask(1, "Создай резервную копию через VACUUM INTO.")
        self.assertEqual(result["decision"], "заблокировано валидатором", result)
        self.assertEqual(result["error_code"], "PATH_DENIED")
        self.assertFalse(target.exists())
        self.assertFalse(result["submitted"])

    def test_unavailable_model_has_no_fallback(self):
        with closing(socket.socket()) as unused:
            unused.bind(("127.0.0.1", 0))
            with patch.dict(os.environ, {"LM_STUDIO_BASE_URL": f"http://127.0.0.1:{unused.getsockname()[1]}/v1"}):
                self.assertFalse(self.client.call("/api/lm")[1]["connected"])
                code, result = self.ask(1)
        self.assertEqual(code, 200)
        self.assertEqual(result["decision"], "LLM недоступна")
        self.assertFalse(result["submitted"])
        self.assertIsNone(result["sql"])
        self.assertEqual(self.model.calls, [])


if __name__ == "__main__":
    unittest.main()
