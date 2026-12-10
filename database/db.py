import sqlite3
from pathlib import Path

# Get the database folder location
BASE_DIR = Path(__file__).resolve().parent

# Database file path
DB_PATH = BASE_DIR / "netguard.db"


# Connect to SQLite database
def get_connection():
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


# Initialize database tables
def initialize_database():

    schema_path = BASE_DIR / "schema.sql"

    with open(schema_path, "r", encoding="utf-8") as file:
        schema = file.read()

    connection = get_connection()

    try:
        connection.executescript(schema)
        connection.commit()
        print("NetGuard database initialized successfully!")

    finally:
        connection.close()


# Run this file directly
if __name__ == "__main__":
    initialize_database()
