import hashlib
import hmac
import math
import os
import re
import secrets
import sqlite3
import time
from datetime import datetime, timezone

import jwt
import requests
from dotenv import load_dotenv
from flask import Flask, jsonify, request, send_from_directory

load_dotenv()

APP_NAME = os.getenv("APP_NAME", "MyApp")
APP_DOMAIN = os.getenv("APP_DOMAIN", "localhost")
SECRET_KEY = os.getenv("SECRET_KEY", "")
TWILIO_ACCOUNT_SID = os.getenv("TWILIO_ACCOUNT_SID", "").strip()
TWILIO_AUTH_TOKEN = os.getenv("TWILIO_AUTH_TOKEN", "").strip()
TWILIO_FROM = os.getenv("TWILIO_FROM", "").strip()
DB_PATH = os.getenv("DB_PATH", os.path.join(os.path.dirname(os.path.abspath(__file__)), "otp_auth.db"))

if len(SECRET_KEY) < 32:
    raise SystemExit("ERROR: SECRET_KEY must be set in .env and be at least 32 characters long.")

E164_RE = re.compile(r"^\+[1-9]\d{6,14}$")
OTP_RE = re.compile(r"^\d{6}$")

OTP_TTL_SECONDS = 300
COOLDOWN_SECONDS = 30
HOURLY_LIMIT = 5
HOURLY_WINDOW_SECONDS = 3600
MAX_ATTEMPTS = 3
JWT_TTL_SECONDS = 7 * 24 * 3600

app = Flask(__name__, static_folder="static", static_url_path="")


def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_conn() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                phone TEXT UNIQUE NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS otps (
                phone TEXT PRIMARY KEY,
                otp_hash TEXT NOT NULL,
                expires_at REAL NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS sms_rate_limits (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                phone TEXT NOT NULL,
                sent_at REAL NOT NULL
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_rate_phone_sent ON sms_rate_limits(phone, sent_at)"
        )


init_db()


def hash_otp(phone: str, otp: str) -> str:
    payload = f"{phone}:{otp}".encode("utf-8")
    return hmac.new(SECRET_KEY.encode("utf-8"), payload, hashlib.sha256).hexdigest()


def build_sms_body(otp: str) -> str:
    return f"Your {APP_NAME} verification code is: {otp}.\n\n@{APP_DOMAIN} #{otp}"


def send_sms(phone: str, body: str):
    """Send SMS via Twilio REST API, or log to console if Twilio keys are missing.

    Returns (ok: bool, is_mock: bool).
    """
    if not (TWILIO_ACCOUNT_SID and TWILIO_AUTH_TOKEN and TWILIO_FROM):
        print(f"\n[MOCK SMS] To: {phone}\n{body}\n", flush=True)
        return True, True

    url = f"https://api.twilio.com/2010-04-01/Accounts/{TWILIO_ACCOUNT_SID}/Messages.json"
    try:
        resp = requests.post(
            url,
            data={"From": TWILIO_FROM, "To": phone, "Body": body},
            auth=(TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN),
            timeout=15,
        )
        if 200 <= resp.status_code < 300:
            return True, False
        print(f"[TWILIO ERROR] status={resp.status_code} body={resp.text}", flush=True)
        return False, False
    except requests.RequestException as exc:
        print(f"[TWILIO EXCEPTION] {exc}", flush=True)
        return False, False


def create_jwt(user_id: int, phone: str) -> str:
    now = int(time.time())
    payload = {
        "sub": str(user_id),
        "phone": phone,
        "iat": now,
        "exp": now + JWT_TTL_SECONDS,
    }
    return jwt.encode(payload, SECRET_KEY, algorithm="HS256")


@app.get("/")
def index():
    return send_from_directory(app.static_folder, "index.html")


@app.post("/send-otp")
def send_otp():
    data = request.get_json(silent=True) or {}
    phone = str(data.get("phone") or "").strip()

    if not E164_RE.fullmatch(phone):
        return jsonify({"error": "Enter a valid E.164 phone number (for example +919876543210)."}), 400

    now = time.time()
    window_start = now - HOURLY_WINDOW_SECONDS

    with get_conn() as conn:
        # Remove rate-limit entries older than 1 hour.
        conn.execute("DELETE FROM sms_rate_limits WHERE sent_at < ?", (window_start,))

        # Enforce 30-second cooldown per phone.
        last_row = conn.execute(
            "SELECT sent_at FROM sms_rate_limits WHERE phone = ? ORDER BY sent_at DESC LIMIT 1",
            (phone,),
        ).fetchone()
        if last_row:
            elapsed = now - last_row["sent_at"]
            if elapsed < COOLDOWN_SECONDS:
                retry_after = max(1, math.ceil(COOLDOWN_SECONDS - elapsed))
                return jsonify({"error": f"Please wait {retry_after}s before requesting another code.", "retry_after": retry_after}), 429

        # Enforce 5 SMS per hour per phone.
        recent_rows = conn.execute(
            "SELECT sent_at FROM sms_rate_limits WHERE phone = ? ORDER BY sent_at ASC",
            (phone,),
        ).fetchall()
        if len(recent_rows) >= HOURLY_LIMIT:
            oldest = recent_rows[0]["sent_at"]
            retry_after = max(1, math.ceil((oldest + HOURLY_WINDOW_SECONDS) - now))
            return jsonify({"error": "Hourly SMS limit reached. Please try again later.", "retry_after": retry_after}), 429

        otp = f"{secrets.randbelow(1_000_000):06d}"
        otp_hash = hash_otp(phone, otp)
        expires_at = now + OTP_TTL_SECONDS

        # Reserve the rate-limit credit and store the hashed OTP before sending.
        cur = conn.execute(
            "INSERT INTO sms_rate_limits (phone, sent_at) VALUES (?, ?)",
            (phone, now),
        )
        credit_id = cur.lastrowid
        conn.execute(
            "INSERT OR REPLACE INTO otps (phone, otp_hash, expires_at, attempts) VALUES (?, ?, ?, 0)",
            (phone, otp_hash, expires_at),
        )

    body = build_sms_body(otp)
    ok, is_mock = send_sms(phone, body)
    if not ok:
        with get_conn() as conn:
            conn.execute("DELETE FROM otps WHERE phone = ?", (phone,))
            conn.execute("DELETE FROM sms_rate_limits WHERE id = ?", (credit_id,))
        return jsonify({"error": "Failed to send SMS. Please try again."}), 502

    payload = {
        "ok": True,
        "phone": phone,
        "retry_after": COOLDOWN_SECONDS,
        "expires_in": OTP_TTL_SECONDS,
        "mock": is_mock,
    }
    if is_mock:
        payload["dev_otp"] = otp
        payload["sms_preview"] = body
    return jsonify(payload)


@app.post("/verify-otp")
def verify_otp():
    data = request.get_json(silent=True) or {}
    phone = str(data.get("phone") or "").strip()
    otp = str(data.get("otp") or "").strip()

    if not E164_RE.fullmatch(phone):
        return jsonify({"error": "Enter a valid E.164 phone number."}), 400
    if not OTP_RE.fullmatch(otp):
        return jsonify({"error": "Enter a valid 6-digit verification code."}), 400

    now = time.time()
    with get_conn() as conn:
        row = conn.execute(
            "SELECT phone, otp_hash, expires_at, attempts FROM otps WHERE phone = ?",
            (phone,),
        ).fetchone()
        if not row:
            return jsonify({"error": "No active code found for this number. Request a new code."}), 400

        if now > row["expires_at"]:
            conn.execute("DELETE FROM otps WHERE phone = ?", (phone,))
            return jsonify({"error": "Code expired. Please request a new one."}), 400

        # Count the attempt first before checking the hash.
        conn.execute("UPDATE otps SET attempts = attempts + 1 WHERE phone = ?", (phone,))
        attempts = row["attempts"] + 1

        if attempts > MAX_ATTEMPTS:
            conn.execute("DELETE FROM otps WHERE phone = ?", (phone,))
            return jsonify({"error": "Too many wrong attempts. Request a new code."}), 429

        expected_hash = row["otp_hash"]
        actual_hash = hash_otp(phone, otp)

        if not hmac.compare_digest(actual_hash, expected_hash):
            if attempts >= MAX_ATTEMPTS:
                conn.execute("DELETE FROM otps WHERE phone = ?", (phone,))
                return jsonify({"error": "Too many wrong attempts. Code invalidated; request a new one."}), 429
            remaining = MAX_ATTEMPTS - attempts
            return jsonify({"error": f"Invalid code. {remaining} attempt{'s' if remaining != 1 else ''} remaining."}), 401

        # Success: delete OTP, create user if new.
        conn.execute("DELETE FROM otps WHERE phone = ?", (phone,))
        created_at = datetime.now(timezone.utc).isoformat()
        conn.execute(
            "INSERT OR IGNORE INTO users (phone, created_at) VALUES (?, ?)",
            (phone, created_at),
        )
        user_row = conn.execute(
            "SELECT id, phone, created_at FROM users WHERE phone = ?",
            (phone,),
        ).fetchone()

    user = {"id": user_row["id"], "phone": user_row["phone"], "created_at": user_row["created_at"]}
    token = create_jwt(user["id"], user["phone"])
    return jsonify({"ok": True, "token": token, "user": user})


@app.get("/me")
def me():
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        return jsonify({"error": "Missing or invalid Authorization header."}), 401

    token = auth_header.split(" ", 1)[1].strip()
    if not token:
        return jsonify({"error": "Missing bearer token."}), 401

    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
    except jwt.PyJWTError:
        return jsonify({"error": "Invalid or expired token."}), 401

    user_id = payload.get("sub")
    with get_conn() as conn:
        user_row = conn.execute(
            "SELECT id, phone, created_at FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()

    if not user_row:
        return jsonify({"error": "User not found."}), 401

    return jsonify(
        {
            "user": {
                "id": user_row["id"],
                "phone": user_row["phone"],
                "created_at": user_row["created_at"],
            }
        }
    )


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
