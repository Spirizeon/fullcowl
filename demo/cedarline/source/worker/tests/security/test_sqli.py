import sqlite3
import unittest

from jobs.repository import find_jobs


class SqliTest(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.db.execute("CREATE TABLE jobs (id INTEGER, status TEXT)")
        self.db.executemany(
            "INSERT INTO jobs VALUES (?, ?)",
            [(1, "done"), (2, "failed")],
        )

    def test_injection_does_not_widen_results(self):
        rows = find_jobs(self.db, "done' OR '1'='1")
        self.assertEqual(rows, [])
