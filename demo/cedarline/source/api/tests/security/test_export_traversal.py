import unittest

from app.export import resolve_export


class ExportTraversalTest(unittest.TestCase):
    def test_rejects_parent_traversal(self):
        with self.assertRaises(ValueError):
            resolve_export("../../etc/passwd")

    def test_accepts_plain_filename(self):
        self.assertTrue(str(resolve_export("report.csv")).endswith("report.csv"))
