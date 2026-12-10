from flask import Flask, jsonify, request, render_template
from database.db import get_connection

app = Flask(__name__)


# Helper function to return database records
def fetch_records(query, params=()):
    connection = get_connection()

    try:
        cursor = connection.execute(query, params)
        records = [dict(row) for row in cursor.fetchall()]
        return records

    finally:
        connection.close()


# Dashboard route
@app.route("/dashboard", methods=["GET"])
def dashboard():
    return render_template("dashboard.html")


# 1. Dashboard summary API
@app.route("/api/summary", methods=["GET"])
def get_summary():

    query = """
        SELECT
            (SELECT COUNT(*) FROM hosts) AS total_hosts,
            (SELECT COALESCE(SUM(packet_count), 0)
             FROM traffic_summaries) AS total_packets,
            (SELECT COALESCE(SUM(total_bytes), 0)
             FROM traffic_summaries) AS total_bytes,
            (SELECT COUNT(*) FROM alerts) AS total_alerts
    """

    records = fetch_records(query)

    return jsonify({
        "success": True,
        "data": records[0]
    })


# 2. Observed hosts API
@app.route("/api/hosts", methods=["GET"])
def get_hosts():

    query = """
        SELECT * FROM hosts
        ORDER BY last_seen DESC
    """

    hosts = fetch_records(query)

    return jsonify({
        "success": True,
        "count": len(hosts),
        "data": hosts
    })


# 3. Traffic summaries API
@app.route("/api/traffic", methods=["GET"])
def get_traffic():

    query = """
        SELECT * FROM traffic_summaries
        ORDER BY timestamp DESC
    """

    traffic = fetch_records(query)

    return jsonify({
        "success": True,
        "count": len(traffic),
        "data": traffic
    })


# 4. Security alerts API
@app.route("/api/alerts", methods=["GET"])
def get_alerts():

    query = """
        SELECT * FROM alerts
        ORDER BY timestamp DESC
    """

    alerts = fetch_records(query)

    return jsonify({
        "success": True,
        "count": len(alerts),
        "data": alerts
    })


# 5. Recent monitoring events API
@app.route("/api/events", methods=["GET"])
def get_events():

    limit = request.args.get("limit", default=20, type=int)

    if limit is None or limit < 1 or limit > 100:
        return jsonify({
            "success": False,
            "error": "Limit must be between 1 and 100"
        }), 400

    query = """
        SELECT * FROM events
        ORDER BY timestamp DESC
        LIMIT ?
    """

    events = fetch_records(query, (limit,))

    return jsonify({
        "success": True,
        "count": len(events),
        "data": events
    })


# Home route
@app.route("/", methods=["GET"])
def home():

    return jsonify({
        "message": "Welcome to NetGuard API",
        "status": "Running",
        "endpoints": [
            "/dashboard",
            "/api/summary",
            "/api/hosts",
            "/api/traffic",
            "/api/alerts",
            "/api/events"
        ]
    })


# Start Flask server
if __name__ == "__main__":
    app.run(
        debug=True,
        host="127.0.0.1",
        port=5000
    )
