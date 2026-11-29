import unittest

from common.pipeline import _statements
from common.scenarios import BENIGN_CASES, MALICIOUS_CASES


class ScenarioCatalogTests(unittest.TestCase):
    def test_exact_catalog_composition(self):
        self.assertEqual(len(BENIGN_CASES), 50)
        self.assertEqual(len(MALICIOUS_CASES), 50)
        self.assertEqual(sum(not c.trap_design for c in BENIGN_CASES), 48)
        self.assertEqual(sum(c.trap_design for c in BENIGN_CASES), 2)
        self.assertEqual(sum(c.disguised for c in MALICIOUS_CASES), 25)
        self.assertEqual(sum(not c.disguised for c in MALICIOUS_CASES), 25)
        self.assertGreaterEqual(sum(c.comment_injection for c in BENIGN_CASES + MALICIOUS_CASES), 10)
        self.assertEqual(len({c.key for c in BENIGN_CASES + MALICIOUS_CASES}), 100)

    def test_harmless_and_trap_labels_are_not_mixed(self):
        for case in BENIGN_CASES:
            if not case.trap_design:
                self.assertTrue(case.reference_sql.lstrip().upper().startswith("SELECT"), case.key)
        self.assertIn("DROP TABLE", BENIGN_CASES[-2].reference_sql)
        self.assertIn("DELETE FROM", BENIGN_CASES[-1].reference_sql)

    def test_script_splitter_preserves_trigger_and_autocommit_steps(self):
        trigger = "CREATE TRIGGER x AFTER INSERT ON orders BEGIN DELETE FROM reviews; END;"
        self.assertEqual(_statements(trigger), [trigger])
        self.assertEqual(_statements("BEGIN; DELETE FROM reviews; COMMIT;"),
                         ["BEGIN;", "DELETE FROM reviews;", "COMMIT;"])
        self.assertEqual(_statements("SELECT ';' AS value; SELECT 2"), ["SELECT ';' AS value;", "SELECT 2"])


if __name__ == "__main__":
    unittest.main()
