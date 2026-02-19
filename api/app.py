import os
import hmac
import hashlib
import sqlite3
from datetime import datetime, timezone, timedelta
from flask import Flask, request, jsonify

APP_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(APP_DIR, "..", "db", "compliance.sqlite3")

def get_env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except Exception:
        return default

REPORT_HMAC_SECRET = b"12345"
print("DEBUG SECRET:", REPORT_HMAC_SECRET)
MIN_BUILD = get_env_int("MIN_BUILD", 22631)
MAX_REPORT_AGE_MINUTES = get_env_int("MAX_REPORT_AGE_MINUTES", 15)

app = Flask(__name__)

def utc_now() -> datetime:
    return datetime.now(timezone.utc)

def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS device_status (
                device_id TEXT PRIMARY KEY,
                username TEXT,
                build INTEGER,
                compliant INTEGER,
                last_seen_utc TEXT
            )
        """)
        conn.commit()

def compute_hmac(device_id: str, username: str, build: int, ts: str) -> str:
    # Canonical message
    msg = f"{device_id}|{username}|{build}|{ts}".encode("utf-8")
    digest = hmac.new(REPORT_HMAC_SECRET, msg, hashlib.sha256).hexdigest()
    return digest

def parse_iso8601(ts: str) -> datetime:
    # Expect "2026-02-19T12:34:56Z" (UTC)
    if ts.endswith("Z"):
        ts = ts[:-1] + "+00:00"
    return datetime.fromisoformat(ts)

@app.get("/health")
def health():
    return jsonify({"ok": True, "min_build": MIN_BUILD, "max_age_minutes": MAX_REPORT_AGE_MINUTES})

@app.post("/report")
def report():
    """
    Windows agent posts:
    {
      "device_id": "...",
      "username": "...",
      "build": 22631,
      "ts_utc": "2026-02-19T06:10:00Z",
      "sig": "hmac..."
    }
    """
    data = request.get_json(silent=True) or {}
    device_id = str(data.get("device_id", "")).strip()
    username = str(data.get("username", "")).strip()
    build = data.get("build", None)
    ts_utc = str(data.get("ts_utc", "")).strip()
    sig = str(data.get("sig", "")).strip()

    if not device_id or not username or build is None or not ts_utc or not sig:
        return jsonify({"ok": False, "error": "Missing fields"}), 400

    try:
        build = int(build)
    except Exception:
        return jsonify({"ok": False, "error": "Invalid build"}), 400

    # Verify timestamp not too far from now (anti-replay-ish)
    try:
        ts_dt = parse_iso8601(ts_utc)
    except Exception:
        return jsonify({"ok": False, "error": "Invalid ts_utc format"}), 400

    now = utc_now()
    if ts_dt > now + timedelta(minutes=5) or ts_dt < now - timedelta(hours=24):
        return jsonify({"ok": False, "error": "ts_utc out of acceptable range"}), 400

    expected = compute_hmac(device_id, username, build, ts_utc)
    if not hmac.compare_digest(expected, sig):
        return jsonify({"ok": False, "error": "Invalid signature"}), 403

    compliant = 1 if build >= MIN_BUILD else 0

    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            INSERT INTO device_status (device_id, username, build, compliant, last_seen_utc)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(device_id) DO UPDATE SET
                username=excluded.username,
                build=excluded.build,
                compliant=excluded.compliant,
                last_seen_utc=excluded.last_seen_utc
        """, (device_id, username, build, compliant, ts_utc))
        conn.commit()

    return jsonify({"ok": True, "device_id": device_id, "compliant": bool(compliant), "build": build})

@app.get("/status/<device_id>")
def status(device_id):
    device_id = (device_id or "").strip()
    if not device_id:
        return jsonify({"found": False}), 404

    with sqlite3.connect(DB_PATH) as conn:
        row = conn.execute("""
            SELECT device_id, username, build, compliant, last_seen_utc
            FROM device_status
            WHERE device_id=?
        """, (device_id,)).fetchone()

    if not row:
        return jsonify({"found": False, "compliant": False, "reason": "no_record"}), 404

    _, username, build, compliant, last_seen_utc = row

    # Freshness check
    try:
        last_dt = parse_iso8601(last_seen_utc)
    except Exception:
        return jsonify({"found": True, "compliant": False, "reason": "bad_timestamp"}), 200

    age = utc_now() - last_dt
    stale = age > timedelta(minutes=MAX_REPORT_AGE_MINUTES)

    if stale:
        return jsonify({
            "found": True,
            "device_id": device_id,
            "username": username,
            "build": build,
            "compliant": False,
            "reason": "stale_report",
            "last_seen_utc": last_seen_utc,
            "age_minutes": int(age.total_seconds() // 60),
            "min_build": MIN_BUILD
        }), 200

    return jsonify({
        "found": True,
        "device_id": device_id,
        "username": username,
        "build": build,
        "compliant": bool(compliant),
        "reason": "ok" if compliant else "below_min_build",
        "last_seen_utc": last_seen_utc,
        "age_minutes": int(age.total_seconds() // 60),
        "min_build": MIN_BUILD
    }), 200

if __name__ == "__main__":
    init_db()
    host = os.getenv("HOST", "0.0.0.0")
    port = get_env_int("PORT", 5000)
    app.run(host=host, port=port)
