
-- Table 1: Store observed hosts
CREATE TABLE IF NOT EXISTS hosts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip_address TEXT NOT NULL UNIQUE,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    packet_count INTEGER DEFAULT 0
);

-- Table 2: Store traffic summaries
CREATE TABLE IF NOT EXISTS traffic_summaries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    protocol TEXT NOT NULL,
    packet_count INTEGER DEFAULT 0,
    total_bytes INTEGER DEFAULT 0,
    timestamp TEXT NOT NULL
);

-- Table 3: Store monitoring events
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    source_ip TEXT,
    destination_ip TEXT,
    description TEXT,
    timestamp TEXT NOT NULL
);

-- Table 4: Store security alerts
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    source_ip TEXT,
    description TEXT NOT NULL,
    timestamp TEXT NOT NULL
);
