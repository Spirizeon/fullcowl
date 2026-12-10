import unittest

from app.notes import get_note
from app.store import Store


class NoteTest(unittest.TestCase):
    def test_owner_can_read_note(self):
        store = Store()
        note = store.add_note(owner_id="alice", body="visit notes")
        result = get_note(store, note["id"], {"id": "alice"})
        self.assertEqual(result["body"], "visit notes")
