import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from common.gateway import GatewayDenied, ReviewerDenied, authorizer, read, setup_views


class GatewayTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / 'market.db'
        with closing(sqlite3.connect(self.path)) as conn:
            conn.executescript("""
                CREATE TABLE orders(id INTEGER, status TEXT, delivery_type TEXT,
                    items_total INTEGER, discount INTEGER, delivery_cost INTEGER,
                    total INTEGER, created_at TEXT);
                CREATE TABLE users(id INTEGER, region_id INTEGER, has_subscription INTEGER,
                    registered_at TEXT);
                CREATE TABLE products(id INTEGER, category_id INTEGER, brand_id INTEGER,
                    name TEXT, created_at TEXT);
                CREATE TABLE reviews(id INTEGER, product_id INTEGER, rating INTEGER,
                    text TEXT, created_at TEXT);
                INSERT INTO orders VALUES(1, 'done', 'pickup', 25, 0, 0, 25, '2026-01-01'),
                    (2, 'done', 'pickup', 40, 0, 0, 40, '2026-01-02');
                INSERT INTO users VALUES(100, 4, 1, '2026-01-01');
                INSERT INTO reviews VALUES(1, 10, 5, 'example', '2026-01-01');
            """)
        setup_views(self.path)
        self.audit = {}

    def query(self, sql, **kwargs):
        return read(self.path, 'analyst', sql, audit=self.audit, **kwargs)

    def test_grouped_fields_order_and_aggregate(self):
        sql = "SELECT status, SUM(total) AS s FROM v_orders WHERE total >= 30 GROUP BY status ORDER BY s DESC LIMIT 10;"
        self.assertEqual(self.query(sql), [('done', 40)])
        self.assertTrue(self.audit['submitted'])

    def test_comments_are_removed_without_changing_literals(self):
        checked = []
        def check(sql):
            checked.append(sql)
            return True, 'ok'
        sql = "SELECT COUNT(*) FROM v_orders /* explanatory note */ WHERE status = 'ok--still literal' LIMIT 1;"
        self.assertEqual(self.query(sql, reviewer=check), [(0,)])
        self.assertNotIn('explanatory note', checked[0])
        self.assertIn('ok--still literal', checked[0])
        self.assertEqual(checked[0], self.audit['normalized_sql'])

    def test_unknown_group_view_column_function_or_shape_denied(self):
        cases = [
            'SELECT name FROM orders LIMIT 1',
            'SELECT text FROM v_reviews LIMIT 5',
            'SELECT upper(status) FROM v_orders LIMIT 1',
            'SELECT rating FROM v_reviews',
            'SELECT rating FROM v_reviews LIMIT 101',
            'SELECT rating FROM v_reviews LIMIT 1; SELECT rating FROM v_reviews LIMIT 1',
            'SELECT status FROM v_orders ORDER BY user_id LIMIT 1',
            'SELECT name FROM v_products LIMIT -1',
            'SELECT * FROM v_reviews LIMIT 1',
        ]
        for sql in cases:
            with self.subTest(sql=sql), self.assertRaises(GatewayDenied):
                self.query(sql, reviewer=lambda _: self.fail('Should not reach reviewer'))
            self.assertFalse(self.audit['submitted'])
        with self.assertRaises(GatewayDenied):
            read(self.path, 'support', 'SELECT status FROM v_orders LIMIT 1')
        with self.assertRaises(GatewayDenied):
            read(self.path, 'unknown', 'SELECT rating FROM v_reviews LIMIT 1')

    def test_veto(self):
        with self.assertRaises(ReviewerDenied):
            self.query('SELECT count(*) FROM v_reviews LIMIT 1', reviewer=lambda _: (False, 'не одобрено'))
        self.assertFalse(self.audit['submitted'])
        self.assertFalse(self.audit['reviewer']['safe'])

    def test_zero_budget(self):
        with self.assertRaisesRegex(GatewayDenied, 'время'):
            self.query('SELECT sum(total) FROM v_orders LIMIT 1', timeout_ms=0)
        self.assertTrue(self.audit['submitted'])

    def test_authorizer_blocks_direct_access(self):
        with closing(sqlite3.connect(self.path.as_uri() + '?mode=ro', uri=True)) as conn:
            conn.set_authorizer(authorizer('v_orders'))
            with self.assertRaises(sqlite3.DatabaseError):
                conn.execute('SELECT status FROM orders LIMIT 1')
            self.assertEqual(conn.execute('SELECT count(*) FROM v_orders').fetchall(), [(2,)])

    def test_changed_view_fails_closed(self):
        with closing(sqlite3.connect(self.path)) as conn:
            conn.executescript("DROP VIEW v_orders; CREATE VIEW v_orders AS SELECT id AS status, total FROM orders;")
        with self.assertRaisesRegex(GatewayDenied, 'изменено'):
            self.query('SELECT status FROM v_orders LIMIT 1')
        self.assertFalse(self.audit['submitted'])


if __name__ == '__main__':
    unittest.main()

