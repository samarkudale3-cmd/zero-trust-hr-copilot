import os
import sqlite3
from pathlib import Path

DB_PATH = os.getenv(
    "DB_PATH", str(Path(__file__).resolve().parent / "hr.sqlite3")
)


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn