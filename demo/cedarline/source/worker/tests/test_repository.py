import sqlite3
import unittest

from jobs.repository import find_jobs


class RepositoryTest(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.db.execute("CREATE TABLE jobs (id INTEGER, status TEXT)")
        self.db.executemany(
            "INSERT INTO jobs VALUES (?, ?)",
            [(1, "done"), (2, "failed")],
        )

    def test_returns_matching_jobs(self):
        self.assertEqual(find_jobs(self.db, "done"), [(1, "done")])
