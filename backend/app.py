import os
import sqlite3
from datetime import datetime, timezone
from flask import Flask, jsonify, request, render_template
import database.db as db_module

app = Flask(__name__)

_initialized_paths = set()


def ensure_database():
    """Ensure the SQLite schema and safe migrations exist for the active DB."""
    current_path = str(db_module.DB_PATH)
    if current_path not in _initialized_paths:
        db_module.initialize_database(quiet=True)
        _initialized_paths.add(current_path)


def fetch_records(query, params=()):
    """Execute a parameterized SELECT query and return rows as dictionaries."""
    ensure_database()
    connection = db_module.get_connection()
    try:
        cursor = connection.execute(query, params)
        return [dict(row) for row in cursor.fetchall()]
    finally:
        connection.close()


def _parse_iso_datetime(value):
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed
    except (ValueError, TypeError):
        return None


def _compute_duration_seconds(started_at, ended_at, status):
    start_dt = _parse_iso_datetime(started_at)
    if start_dt is None:
        return None
    end_dt = _parse_iso_datetime(ended_at)
    if end_dt is None:
        if str(status or "").upper() == "RUNNING":
            end_dt = datetime.now(timezone.utc)
        else:
            return None
    return round(max(0.0, (end_dt - start_dt).total_seconds()), 2)


def _enrich_session(session):
    if not session:
        return None
    enriched = dict(session)
    capture_file = enriched.get("capture_file") or ""
    enriched["capture_filename"] = os.path.basename(capture_file) if capture_file else None
    enriched["duration_seconds"] = _compute_duration_seconds(
        enriched.get("started_at"),
        enriched.get("ended_at"),
        enriched.get("status"),
    )
    return enriched


def _resolve_capture_filter(raw_capture_id):
    """Resolve optional capture_id query parameter ('all', 'latest', or integer).

    Returns (capture_id_int_or_None, session_dict_or_None).
    Raises ValueError for invalid format and LookupError if session not found.
    """
    if raw_capture_id is None:
        return None, None

    value = str(raw_capture_id).strip()
    if not value or value.lower() == "all":
        return None, None

    if value.lower() == "latest":
        rows = fetch_records(
            "SELECT * FROM capture_sessions ORDER BY id DESC LIMIT 1"
        )
        if not rows:
            return None, None
        session = _enrich_session(rows[0])
        return session["id"], session

    try:
        capture_id = int(value)
        if capture_id < 1:
            raise ValueError()
    except ValueError:
        raise ValueError("capture_id must be a positive integer, 'latest', or 'all'.")

    rows = fetch_records(
        "SELECT * FROM capture_sessions WHERE id = ?",
        (capture_id,),
    )
    if not rows:
        raise LookupError(f"Capture session {capture_id} not found.")
    return capture_id, _enrich_session(rows[0])


# Error handlers returning safe JSON responses without internal details
@app.errorhandler(sqlite3.Error)
def handle_database_error(_error):
    return jsonify({
        "success": False,
        "error": "Database operation failed."
    }), 500


@app.errorhandler(404)
def handle_not_found(_error):
    return jsonify({
        "success": False,
        "error": "Requested resource was not found."
    }), 404


@app.errorhandler(405)
def handle_method_not_allowed(_error):
    return jsonify({
        "success": False,
        "error": "HTTP method is not allowed for this endpoint."
    }), 405


@app.errorhandler(500)
def handle_internal_error(_error):
    return jsonify({
        "success": False,
        "error": "An internal server error occurred."
    }), 500


# Dashboard route
@app.route("/dashboard", methods=["GET"])
def dashboard():
    return render_template("dashboard.html")


# 1. Dashboard summary API
@app.route("/api/summary", methods=["GET"])
def get_summary():
    try:
        capture_id, selected_session = _resolve_capture_filter(
            request.args.get("capture_id")
        )
    except ValueError as err:
        return jsonify({"success": False, "error": str(err)}), 400
    except LookupError as err:
        return jsonify({"success": False, "error": str(err)}), 404

    latest_rows = fetch_records(
        "SELECT * FROM capture_sessions ORDER BY id DESC LIMIT 1"
    )
    latest_session = _enrich_session(latest_rows[0]) if latest_rows else None
    reference_session = selected_session if capture_id is not None else latest_session

    total_hosts = fetch_records("SELECT COUNT(*) AS cnt FROM hosts")[0]["cnt"]

    if capture_id is not None:
        counts = fetch_records(
            """
            SELECT
                (SELECT COALESCE(SUM(packet_count), 0)
                 FROM traffic_summaries WHERE capture_id = ?) AS total_packets,
                (SELECT COALESCE(SUM(total_bytes), 0)
                 FROM traffic_summaries WHERE capture_id = ?) AS total_bytes,
                (SELECT COUNT(*) FROM alerts WHERE capture_id = ?) AS total_alerts,
                (SELECT COUNT(*) FROM events WHERE capture_id = ?) AS total_events,
                (SELECT COUNT(DISTINCT source_ip)
                 FROM events
                 WHERE capture_id = ? AND event_type = 'HOST_OBSERVED') AS session_observed_hosts
            """,
            (capture_id, capture_id, capture_id, capture_id, capture_id),
        )[0]
        scope = "session"
    else:
        counts = fetch_records(
            """
            SELECT
                (SELECT COALESCE(SUM(packet_count), 0)
                 FROM traffic_summaries) AS total_packets,
                (SELECT COALESCE(SUM(total_bytes), 0)
                 FROM traffic_summaries) AS total_bytes,
                (SELECT COUNT(*) FROM alerts) AS total_alerts,
                (SELECT COUNT(*) FROM events) AS total_events
            """
        )[0]
        counts["session_observed_hosts"] = total_hosts
        scope = "all"

    total_packets = int(counts["total_packets"] or 0)
    total_bytes = int(counts["total_bytes"] or 0)
    average_packet_size = round(total_bytes / total_packets, 2) if total_packets > 0 else 0.0

    data = {
        "total_hosts": total_hosts,
        "session_observed_hosts": int(counts["session_observed_hosts"] or 0),
        "total_packets": total_packets,
        "total_bytes": total_bytes,
        "average_packet_size": average_packet_size,
        "total_alerts": int(counts["total_alerts"] or 0),
        "total_events": int(counts["total_events"] or 0),
        "scope": scope,
        "capture_id": reference_session["id"] if reference_session else None,
        "interface": reference_session["interface"] if reference_session else None,
        "capture_status": reference_session["status"] if reference_session else "NO_CAPTURE",
        "capture_file": reference_session["capture_filename"] if reference_session else None,
        "started_at": reference_session["started_at"] if reference_session else None,
        "ended_at": reference_session["ended_at"] if reference_session else None,
        "duration_seconds": reference_session["duration_seconds"] if reference_session else None,
        "current_session": reference_session,
    }

    return jsonify({
        "success": True,
        "data": data
    })


# 2. Observed hosts API
@app.route("/api/hosts", methods=["GET"])
def get_hosts():
    search = (request.args.get("search") or "").strip()
    address_type = (request.args.get("address_type") or "").strip()
    sort_by = (request.args.get("sort_by") or "last_seen").strip()
    order = (request.args.get("order") or "desc").strip().lower()

    allowed_sorts = {
        "last_seen": "last_seen",
        "first_seen": "first_seen",
        "packet_count": "packet_count",
        "packets_sent": "packets_sent",
        "packets_received": "packets_received",
        "bytes_sent": "bytes_sent",
        "bytes_received": "bytes_received",
        "total_bytes": "(COALESCE(bytes_sent, 0) + COALESCE(bytes_received, 0))",
        "ip_address": "ip_address",
    }
    sort_expr = allowed_sorts.get(sort_by, "last_seen")
    order_dir = "ASC" if order == "asc" else "DESC"

    clauses = []
    params = []

    if search:
        clauses.append("(ip_address LIKE ? OR mac_addresses LIKE ?)")
        like_term = f"%{search}%"
        params.extend([like_term, like_term])

    if address_type and address_type.lower() != "all":
        if address_type.upper() == "UNCLASSIFIED":
            clauses.append("(address_type IS NULL OR address_type = '')")
        else:
            clauses.append("UPPER(COALESCE(address_type, '')) = UPPER(?)")
            params.append(address_type)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    query = f"""
        SELECT * FROM hosts
        {where_sql}
        ORDER BY {sort_expr} {order_dir}, id DESC
    """
    hosts = fetch_records(query, tuple(params))

    return jsonify({
        "success": True,
        "count": len(hosts),
        "data": hosts
    })


# 3. Traffic summaries API
@app.route("/api/traffic", methods=["GET"])
def get_traffic():
    try:
        capture_id, _ = _resolve_capture_filter(request.args.get("capture_id"))
    except ValueError as err:
        return jsonify({"success": False, "error": str(err)}), 400
    except LookupError as err:
        return jsonify({"success": False, "error": str(err)}), 404

    if capture_id is not None:
        traffic = fetch_records(
            """
            SELECT * FROM traffic_summaries
            WHERE capture_id = ?
            ORDER BY timestamp DESC, id DESC
            """,
            (capture_id,),
        )
    else:
        traffic = fetch_records(
            """
            SELECT * FROM traffic_summaries
            ORDER BY timestamp DESC, id DESC
            """
        )

    by_protocol = {}
    total_packets = 0
    total_bytes = 0

    for row in traffic:
        proto = row.get("protocol") or "UNKNOWN"
        pkts = int(row.get("packet_count") or 0)
        b_cnt = int(row.get("total_bytes") or 0)
        total_packets += pkts
        total_bytes += b_cnt

        entry = by_protocol.setdefault(proto, {
            "protocol": proto,
            "packet_count": 0,
            "total_bytes": 0,
            "record_count": 0,
            "latest_timestamp": row.get("timestamp"),
        })
        entry["packet_count"] += pkts
        entry["total_bytes"] += b_cnt
        entry["record_count"] += 1
        if row.get("timestamp") and (
            not entry["latest_timestamp"] or row["timestamp"] > entry["latest_timestamp"]
        ):
            entry["latest_timestamp"] = row["timestamp"]

    protocol_breakdown = sorted(
        by_protocol.values(),
        key=lambda item: item["packet_count"],
        reverse=True,
    )

    return jsonify({
        "success": True,
        "count": len(traffic),
        "data": traffic,
        "summary": {
            "total_packets": total_packets,
            "total_bytes": total_bytes,
            "average_packet_size": round(total_bytes / total_packets, 2) if total_packets > 0 else 0.0,
            "protocol_count": len(protocol_breakdown),
            "by_protocol": protocol_breakdown,
        }
    })


# 4. Security alerts API
@app.route("/api/alerts", methods=["GET"])
def get_alerts():
    try:
        capture_id, _ = _resolve_capture_filter(request.args.get("capture_id"))
    except ValueError as err:
        return jsonify({"success": False, "error": str(err)}), 400
    except LookupError as err:
        return jsonify({"success": False, "error": str(err)}), 404

    severity = (request.args.get("severity") or "").strip()
    alert_type = (request.args.get("alert_type") or "").strip()
    detector = (request.args.get("detector") or "").strip()
    source_ip = (request.args.get("source_ip") or "").strip()
    destination_ip = (request.args.get("destination_ip") or "").strip()
    since_id_raw = request.args.get("since_id")
    since_id = None
    if since_id_raw is not None:
        try:
            since_id = int(since_id_raw)
            if since_id < 0:
                raise ValueError()
        except ValueError:
            return jsonify({"success": False, "error": "since_id must be zero or greater."}), 400

    clauses = []
    params = []

    if capture_id is not None:
        clauses.append("capture_id = ?")
        params.append(capture_id)

    if severity and severity.lower() != "all":
        clauses.append("LOWER(COALESCE(severity, '')) = LOWER(?)")
        params.append(severity)

    if alert_type and alert_type.lower() != "all":
        clauses.append("LOWER(COALESCE(alert_type, '')) = LOWER(?)")
        params.append(alert_type)

    if detector and detector.lower() != "all":
        if detector.lower() == "unspecified":
            clauses.append("(detector IS NULL OR detector = '')")
        else:
            clauses.append("LOWER(COALESCE(detector, '')) = LOWER(?)")
            params.append(detector)

    if source_ip:
        clauses.append("COALESCE(source_ip, '') LIKE ?")
        params.append(f"%{source_ip}%")

    if destination_ip:
        clauses.append("COALESCE(destination_ip, '') LIKE ?")
        params.append(f"%{destination_ip}%")

    if since_id is not None:
        clauses.append("id > ?")
        params.append(since_id)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    order_sql = "ASC" if since_id is not None else "DESC"
    alerts = fetch_records(
        f"""
        SELECT * FROM alerts
        {where_sql}
        ORDER BY id {order_sql}
        LIMIT 100
        """,
        tuple(params),
    )

    return jsonify({
        "success": True,
        "count": len(alerts),
        "data": alerts
    })


# 5. Recent monitoring events API
@app.route("/api/events", methods=["GET"])
def get_events():
    limit = request.args.get("limit", default=20, type=int)
    offset = request.args.get("offset", default=0, type=int)

    if limit is None or limit < 1 or limit > 100:
        return jsonify({
            "success": False,
            "error": "Limit must be between 1 and 100"
        }), 400

    if offset is None or offset < 0:
        return jsonify({
            "success": False,
            "error": "Offset must be zero or greater"
        }), 400

    try:
        capture_id, _ = _resolve_capture_filter(request.args.get("capture_id"))
    except ValueError as err:
        return jsonify({"success": False, "error": str(err)}), 400
    except LookupError as err:
        return jsonify({"success": False, "error": str(err)}), 404

    event_type = (request.args.get("event_type") or "").strip()
    search = (request.args.get("search") or "").strip()
    has_destination = (request.args.get("has_destination") or "").strip().lower()
    order = (request.args.get("order") or "desc").strip().lower()
    order_dir = "ASC" if order == "asc" else "DESC"

    clauses = []
    params = []

    if capture_id is not None:
        clauses.append("capture_id = ?")
        params.append(capture_id)

    if event_type and event_type.lower() != "all":
        clauses.append("LOWER(COALESCE(event_type, '')) = LOWER(?)")
        params.append(event_type)

    if has_destination in {"true", "1", "yes"}:
        clauses.append("destination_ip IS NOT NULL AND TRIM(destination_ip) != ''")

    if search:
        clauses.append(
            "(COALESCE(source_ip, '') LIKE ? OR COALESCE(destination_ip, '') LIKE ? "
            "OR COALESCE(description, '') LIKE ? OR COALESCE(event_type, '') LIKE ?)"
        )
        like_term = f"%{search}%"
        params.extend([like_term, like_term, like_term, like_term])

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""

    total_count = fetch_records(
        f"SELECT COUNT(*) AS cnt FROM events {where_sql}",
        tuple(params),
    )[0]["cnt"]

    events = fetch_records(
        f"""
        SELECT * FROM events
        {where_sql}
        ORDER BY timestamp {order_dir}, id {order_dir}
        LIMIT ? OFFSET ?
        """,
        tuple(params) + (limit, offset),
    )

    return jsonify({
        "success": True,
        "count": len(events),
        "total_count": total_count,
        "data": events
    })


# 6. Capture sessions API
@app.route("/api/captures", methods=["GET"])
def get_captures():
    rows = fetch_records(
        """
        SELECT
            cs.*,
            (SELECT COUNT(*) FROM alerts a WHERE a.capture_id = cs.id) AS alert_count,
            (SELECT COUNT(*) FROM events e WHERE e.capture_id = cs.id) AS event_count,
            (SELECT COUNT(*) FROM traffic_summaries ts WHERE ts.capture_id = cs.id) AS protocol_count,
            (SELECT COALESCE(SUM(ts.packet_count), 0)
             FROM traffic_summaries ts WHERE ts.capture_id = cs.id) AS recorded_packets,
            (SELECT COALESCE(SUM(ts.total_bytes), 0)
             FROM traffic_summaries ts WHERE ts.capture_id = cs.id) AS recorded_bytes
        FROM capture_sessions cs
        ORDER BY cs.id DESC
        """
    )

    sessions = [_enrich_session(row) for row in rows]

    return jsonify({
        "success": True,
        "count": len(sessions),
        "data": sessions
    })


@app.route("/api/captures/<int:capture_id>", methods=["GET"])
def get_capture_detail(capture_id):
    rows = fetch_records(
        """
        SELECT
            cs.*,
            (SELECT COUNT(*) FROM alerts a WHERE a.capture_id = cs.id) AS alert_count,
            (SELECT COUNT(*) FROM events e WHERE e.capture_id = cs.id) AS event_count,
            (SELECT COALESCE(SUM(ts.packet_count), 0)
             FROM traffic_summaries ts WHERE ts.capture_id = cs.id) AS recorded_packets,
            (SELECT COALESCE(SUM(ts.total_bytes), 0)
             FROM traffic_summaries ts WHERE ts.capture_id = cs.id) AS recorded_bytes
        FROM capture_sessions cs
        WHERE cs.id = ?
        """,
        (capture_id,),
    )

    if not rows:
        return jsonify({
            "success": False,
            "error": f"Capture session {capture_id} not found."
        }), 404

    session = _enrich_session(rows[0])
    protocols = fetch_records(
        """
        SELECT * FROM traffic_summaries
        WHERE capture_id = ?
        ORDER BY packet_count DESC
        """,
        (capture_id,),
    )
    alerts = fetch_records(
        """
        SELECT * FROM alerts
        WHERE capture_id = ?
        ORDER BY timestamp DESC, id DESC
        """,
        (capture_id,),
    )
    events = fetch_records(
        """
        SELECT * FROM events
        WHERE capture_id = ?
        ORDER BY timestamp DESC, id DESC
        LIMIT 50
        """,
        (capture_id,),
    )

    session["protocols"] = protocols
    session["alerts"] = alerts
    session["events"] = events

    return jsonify({
        "success": True,
        "data": session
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
            "/api/events",
            "/api/captures",
            "/api/captures/<capture_id>"
        ]
    })


# Start Flask server
if __name__ == "__main__":
    ensure_database()
    app.run(
        debug=True,
        host="127.0.0.1",
        port=5000
    )
