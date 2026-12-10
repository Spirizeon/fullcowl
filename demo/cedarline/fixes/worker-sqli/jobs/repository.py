def find_jobs(db, status):
    cur = db.execute("SELECT id, status FROM jobs WHERE status = ?", (status,))
    return cur.fetchall()
