class Store:
    """Tiny in-memory note store used by the demo tests."""

    def __init__(self):
        self._notes = {}
        self._next_id = 1

    def add_note(self, owner_id, body):
        note = {"id": self._next_id, "owner_id": owner_id, "body": body}
        self._notes[note["id"]] = note
        self._next_id += 1
        return note

    def get_note(self, note_id):
        return self._notes.get(note_id)
