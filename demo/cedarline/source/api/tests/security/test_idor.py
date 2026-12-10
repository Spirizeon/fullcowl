import unittest

from app.notes import get_note
from app.store import Store


class IdorTest(unittest.TestCase):
    def test_other_user_cannot_read_note(self):
        store = Store()
        note = store.add_note(owner_id="alice", body="alice chart")
        with self.assertRaises(PermissionError):
            get_note(store, note["id"], {"id": "bob"})
