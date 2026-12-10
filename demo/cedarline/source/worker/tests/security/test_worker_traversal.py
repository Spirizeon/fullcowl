import unittest

from jobs.export import resolve_export


class WorkerTraversalTest(unittest.TestCase):
    def test_rejects_parent_traversal(self):
        with self.assertRaises(ValueError):
            resolve_export("../secrets.txt")
