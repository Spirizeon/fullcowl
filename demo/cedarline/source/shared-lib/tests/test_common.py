import unittest

import cedarline_common


class CommonTest(unittest.TestCase):
    def test_package_imports(self):
        self.assertTrue(cedarline_common.__doc__)
