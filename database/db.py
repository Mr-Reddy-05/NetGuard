import sqlite3
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "netguard.db"


def get_connection():
    connection = sqlite3.connect(DB_PATH, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA busy_timeout = 10000")
    return connection


def _ensure_column(connection, table, column, definition):
    existing = {
        row["name"]
        for row in connection.execute(f"PRAGMA table_info({table})")
    }
    if column not in existing:
        connection.execute(
            f"ALTER TABLE {table} ADD COLUMN {column} {definition}"
        )


def initialize_database(quiet=False):
    """Create the schema and safely migrate older NetGuard databases.

    Existing records are preserved. This function never drops or recreates
    existing tables.
    """
    schema_path = BASE_DIR / "schema.sql"
    with open(schema_path, "r", encoding="utf-8") as file:
        schema = file.read()

    connection = get_connection()
    try:
        connection.executescript(schema)

        # Add live-monitoring fields to existing tables without deleting data.
        host_columns = {
            "address_type": "TEXT",
            "packets_sent": "INTEGER NOT NULL DEFAULT 0",
            "packets_received": "INTEGER NOT NULL DEFAULT 0",
            "bytes_sent": "INTEGER NOT NULL DEFAULT 0",
            "bytes_received": "INTEGER NOT NULL DEFAULT 0",
            "mac_addresses": "TEXT NOT NULL DEFAULT '[]'",
        }
        for column, definition in host_columns.items():
            _ensure_column(connection, "hosts", column, definition)

        _ensure_column(connection, "traffic_summaries", "capture_id", "INTEGER")
        _ensure_column(connection, "events", "capture_id", "INTEGER")
        _ensure_column(connection, "alerts", "destination_ip", "TEXT")
        _ensure_column(connection, "alerts", "source_mac", "TEXT")
        _ensure_column(connection, "alerts", "destination_mac", "TEXT")
        _ensure_column(connection, "alerts", "detector", "TEXT")
        _ensure_column(connection, "alerts", "evidence", "TEXT")
        _ensure_column(connection, "alerts", "capture_id", "INTEGER")

        connection.executescript("""
            CREATE TABLE IF NOT EXISTS capture_sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                interface TEXT NOT NULL,
                capture_file TEXT NOT NULL,
                started_at TEXT NOT NULL,
                ended_at TEXT,
                status TEXT NOT NULL DEFAULT 'RUNNING',
                packet_count INTEGER NOT NULL DEFAULT 0,
                total_bytes INTEGER NOT NULL DEFAULT 0
            );

            CREATE UNIQUE INDEX IF NOT EXISTS
                idx_traffic_capture_protocol
                ON traffic_summaries(capture_id, protocol);

            CREATE INDEX IF NOT EXISTS idx_hosts_last_seen
                ON hosts(last_seen);

            CREATE INDEX IF NOT EXISTS idx_traffic_timestamp
                ON traffic_summaries(timestamp);

            CREATE INDEX IF NOT EXISTS idx_events_timestamp
                ON events(timestamp);

            CREATE INDEX IF NOT EXISTS idx_alerts_timestamp
                ON alerts(timestamp);

            CREATE INDEX IF NOT EXISTS idx_alerts_severity
                ON alerts(severity);
        """)

        connection.commit()
        if not quiet:
            print("NetGuard database initialized successfully (safe migrations applied).")
    finally:
        connection.close()


if __name__ == "__main__":
    initialize_database()
