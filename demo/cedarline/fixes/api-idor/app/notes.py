def get_note(store, note_id, user):
    note = store.get_note(note_id)
    if note is None:
        raise KeyError(note_id)
    if note["owner_id"] != user["id"]:
        raise PermissionError("note belongs to another user")
    return note
