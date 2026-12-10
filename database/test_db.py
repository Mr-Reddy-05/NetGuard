
import sqlite3
from datetime import datetime, timezone
from database.db import get_connection

# Current timestamp
now = datetime.now(timezone.utc).isoformat()

# Connect to database
connection = get_connection()
cursor = connection.cursor()

# 1. Insert an observed host
cursor.execute("""
    INSERT OR IGNORE INTO hosts
    (ip_address, first_seen, last_seen, packet_count)
    VALUES (?, ?, ?, ?)
""", ("192.168.1.10", now, now, 25))

# 2. Insert traffic summary
cursor.execute("""
    INSERT INTO traffic_summaries
    (protocol, packet_count, total_bytes, timestamp)
    VALUES (?, ?, ?, ?)
""", ("TCP", 100, 50000, now))

# 3. Insert monitoring event
cursor.execute("""
    INSERT INTO events
    (event_type, source_ip, destination_ip, description, timestamp)
    VALUES (?, ?, ?, ?, ?)
""", ("Connection", "192.168.1.10", "8.8.8.8",
      "TCP connection observed", now))

# 4. Insert security alert
cursor.execute("""
    INSERT INTO alerts
    (alert_type, severity, source_ip, description, timestamp)
    VALUES (?, ?, ?, ?, ?)
""", ("Port Scan", "High", "192.168.1.10",
      "Suspicious port scanning detected", now))

connection.commit()

print("\n--- OBSERVED HOSTS ---")
for row in cursor.execute("SELECT * FROM hosts"):
    print(dict(row))

print("\n--- TRAFFIC SUMMARIES ---")
for row in cursor.execute("SELECT * FROM traffic_summaries"):
    print(dict(row))

print("\n--- MONITORING EVENTS ---")
for row in cursor.execute("SELECT * FROM events"):
    print(dict(row))

print("\n--- SECURITY ALERTS ---")
for row in cursor.execute("SELECT * FROM alerts"):
    print(dict(row))

connection.close()
print("\nDatabase operations completed!")
