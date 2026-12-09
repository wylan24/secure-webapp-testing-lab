"""Create the database and fake seed data.

All accounts and passwords here are fake test values for local training only.
"""
from db import connect, init_schema
from passwords import hash_password

# Fake test accounts. These passwords exist only in this demo.
TEST_USERS = [
    ("alice", "alice-password-1", 0),
    ("bob", "bob-password-1", 0),
    ("admin", "admin-password-1", 1),
]

NOTES = [
    ("alice", "Shopping list", "Milk, eggs, bread."),
    ("alice", "Alice private plan", "FAKE-DEMO-PRIVATE-NOTE: Alice's private note."),
    ("bob", "Bob ideas", "Learn about SQL injection."),
    ("admin", "Admin runbook", "FAKE-DEMO-ADMIN-NOTE: rotate the demo keys on Friday."),
]

COMMENTS = [
    ("alice", "Welcome to the public comment board."),
    ("bob", "Hello from Bob."),
]


def seed(conn=None):
    conn = conn or connect()
    init_schema(conn)
    if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]:
        return conn
    for username, password, is_admin in TEST_USERS:
        conn.execute(
            "INSERT INTO users (username, password_hash, is_admin) VALUES (?, ?, ?)",
            (username, hash_password(password), is_admin),
        )
    ids = {r["username"]: r["id"] for r in conn.execute("SELECT id, username FROM users")}
    for owner, title, body in NOTES:
        conn.execute(
            "INSERT INTO notes (owner_id, title, body) VALUES (?, ?, ?)", (ids[owner], title, body)
        )
    for author, body in COMMENTS:
        conn.execute("INSERT INTO comments (author, body) VALUES (?, ?)", (author, body))
    conn.commit()
    return conn


if __name__ == "__main__":
    seed()
    print("Database seeded.")
