import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import time
import uuid

import requests
from dotenv import load_dotenv
from flask import (
    Flask,
    Response,
    abort,
    jsonify,
    redirect,
    render_template,
    request,
    send_from_directory,
    session,
)
from twilio.request_validator import RequestValidator
from twilio.rest import Client
from twilio.twiml.voice_response import VoiceResponse

load_dotenv()
app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

BASE = os.path.dirname(os.path.abspath(__file__))
REC = os.path.join(BASE, "recordings")
DB = os.path.join(BASE, "data.db")
SECRET_FILE = os.path.join(BASE, ".secret_key")
os.makedirs(REC, exist_ok=True)


def load_secret_key():
    env_key = os.getenv("SECRET_KEY")
    if env_key:
        return env_key
    if os.path.exists(SECRET_FILE):
        with open(SECRET_FILE, "r", encoding="utf-8") as f:
            key = f.read().strip()
            if key:
                return key
    key = secrets.token_hex(32)
    with open(SECRET_FILE, "w", encoding="utf-8") as f:
        f.write(key)
    return key


app.secret_key = load_secret_key()


def db(sql, args=()):
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    with con:
        rows = con.execute(sql, args).fetchall()
    con.close()
    return rows


def init_db():
    db(
        "CREATE TABLE IF NOT EXISTS users("
        "phone TEXT PRIMARY KEY, "
        "created_at TEXT DEFAULT (datetime('now','localtime')), "
        "contacts_allowed INTEGER DEFAULT 0)"
    )
    db(
        "CREATE TABLE IF NOT EXISTS otp_codes("
        "phone TEXT PRIMARY KEY, "
        "code_hash TEXT NOT NULL, "
        "expires_at INTEGER NOT NULL, "
        "attempts INTEGER DEFAULT 0)"
    )
    db(
        "CREATE TABLE IF NOT EXISTS contacts("
        "owner TEXT NOT NULL, "
        "phone TEXT NOT NULL, "
        "name TEXT NOT NULL, "
        "PRIMARY KEY(owner, phone))"
    )
    db(
        "CREATE TABLE IF NOT EXISTS messages("
        "phone TEXT PRIMARY KEY, "
        "name TEXT, "
        "file TEXT, "
        "owner TEXT DEFAULT '')"
    )
    db(
        "CREATE TABLE IF NOT EXISTS calls("
        "sid TEXT PRIMARY KEY, "
        "phone TEXT, "
        "time TEXT DEFAULT (datetime('now','localtime')), "
        "voicemail TEXT, "
        "owner TEXT DEFAULT '')"
    )
    # Safely migrate older tables that lacked the owner column.
    msg_cols = {r["name"] for r in db("PRAGMA table_info(messages)")}
    if "owner" not in msg_cols:
        db("ALTER TABLE messages ADD COLUMN owner TEXT DEFAULT ''")
    call_cols = {r["name"] for r in db("PRAGMA table_info(calls)")}
    if "owner" not in call_cols:
        db("ALTER TABLE calls ADD COLUMN owner TEXT DEFAULT ''")


init_db()


def clean(phone):
    """Keep the last 10 digits, so +91 98765 43210 matches 9876543210."""
    return re.sub(r"\D", "", phone or "")[-10:]


def hash_otp(phone, code):
    msg = f"{phone}:{code}".encode("utf-8")
    return hmac.new(app.secret_key.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def current_user():
    return session.get("user_phone")


def is_test_mode():
    return os.getenv("TEST_MODE") == "1"


def send_sms_otp(raw_phone, phone_10, code):
    """Send OTP via Twilio SMS when configured, or log it in test mode."""
    sid = os.getenv("TWILIO_ACCOUNT_SID", "").strip()
    token = os.getenv("TWILIO_AUTH_TOKEN", "").strip()
    from_num = os.getenv("TWILIO_PHONE_NUMBER", "").strip()
    if is_test_mode() or not (sid and token and from_num):
        print(f"[OTP TEST MODE] Phone: {phone_10} | Code: {code}", flush=True)
        return True, code
    to_num = raw_phone.strip() if raw_phone.strip().startswith("+") else "+91" + phone_10
    try:
        client = Client(sid, token)
        client.messages.create(
            body=f"Your Call Assistant verification code is {code}. It expires in 5 minutes.",
            from_=from_num,
            to=to_num,
        )
        return True, None
    except Exception as exc:
        print(f"[OTP SMS ERROR] {exc}", flush=True)
        return False, None


def parse_vcard(text):
    """Parse contacts from a .vcf (vCard) export file."""
    unfolded = re.sub(r"\r?\n[ \t]", "", text)
    results = []
    for block in unfolded.split("BEGIN:VCARD"):
        if "END:VCARD" not in block:
            continue
        name = ""
        phones = []
        for line in block.splitlines():
            line = line.strip()
            if not line or ":" not in line:
                continue
            key, val = line.split(":", 1)
            key_upper = key.upper().split(";")[0]
            if key_upper == "FN" and not name:
                name = val.strip()
            elif key_upper == "N" and not name:
                parts = [p.strip() for p in val.split(";") if p.strip()]
                if parts:
                    name = " ".join(parts[::-1]) if len(parts) > 1 else parts[0]
            elif key_upper == "TEL":
                p = clean(val)
                if len(p) == 10:
                    phones.append(p)
        for p in phones:
            results.append((p, name or p))
    return results


@app.before_request
def protect():
    """Session auth for user pages; signature check for Twilio webhooks."""
    path = request.path
    if path.startswith("/audio/"):
        return
    if path.startswith("/twilio/"):
        if is_test_mode():
            return
        url = os.getenv("PUBLIC_URL", "").rstrip("/") + request.full_path.rstrip("?")
        check = RequestValidator(os.getenv("TWILIO_AUTH_TOKEN", ""))
        if not check.validate(url, request.form, request.headers.get("X-Twilio-Signature", "")):
            abort(403)
        return

    # Block other websites from posting to our pages.
    origin = request.headers.get("Origin")
    if request.method == "POST" and origin and origin.split("//")[-1] != request.host:
        abort(403)

    if path in ("/login", "/auth/send-otp", "/auth/verify-otp", "/auth/logout"):
        return

    if not current_user():
        if request.method == "GET" and not path.startswith("/api/"):
            return redirect("/login")
        return jsonify({"error": "Login required."}), 401


@app.get("/login")
def login_page():
    if current_user():
        return redirect("/")
    return render_template("login.html", test_mode=is_test_mode())


@app.post("/auth/send-otp")
def send_otp():
    data = request.get_json(silent=True) or request.form
    raw_phone = (data.get("phone") or "").strip()
    phone = clean(raw_phone)
    if len(phone) != 10:
        return jsonify({"error": "Enter a valid 10-digit mobile number."}), 400

    code = f"{secrets.randbelow(1000000):06d}"
    expires_at = int(time.time()) + 300
    app_name = os.getenv("APP_NAME", "Call Assistant")
    app_domain = os.getenv("APP_DOMAIN", request.host.split(":")[0])
    sms_body = f"Your {app_name} verification code is: {code}.\n\n@{app_domain} #{code}"
    ok, debug_code = send_sms_otp(raw_phone, phone, code)
    if not ok:
        return jsonify({"error": "Could not send OTP SMS. Check Twilio settings."}), 502

    db(
        "INSERT OR REPLACE INTO otp_codes(phone, code_hash, expires_at, attempts) VALUES(?,?,?,0)",
        (phone, hash_otp(phone, code), expires_at),
    )
    payload = {"ok": True, "phone": phone, "message": "OTP sent successfully."}
    if debug_code:
        payload["test_otp"] = debug_code
        payload["sms_preview"] = sms_body
    return jsonify(payload)


@app.post("/auth/verify-otp")
def verify_otp():
    data = request.get_json(silent=True) or request.form
    phone = clean(data.get("phone"))
    code = re.sub(r"\D", "", data.get("otp") or "")
    if len(phone) != 10 or len(code) != 6:
        return jsonify({"error": "Enter your 10-digit number and 6-digit OTP."}), 400

    rows = db("SELECT * FROM otp_codes WHERE phone=?", (phone,))
    if not rows:
        return jsonify({"error": "No OTP requested for this number. Request a new code."}), 400
    row = rows[0]

    if int(time.time()) > row["expires_at"]:
        db("DELETE FROM otp_codes WHERE phone=?", (phone,))
        return jsonify({"error": "OTP expired. Please request a new code."}), 400
    if row["attempts"] >= 5:
        db("DELETE FROM otp_codes WHERE phone=?", (phone,))
        return jsonify({"error": "Too many wrong attempts. Please request a new OTP."}), 429

    expected = hash_otp(phone, code)
    if not hmac.compare_digest(expected, row["code_hash"]):
        db("UPDATE otp_codes SET attempts=attempts+1 WHERE phone=?", (phone,))
        return jsonify({"error": "Invalid OTP. Please check and try again."}), 401

    db("DELETE FROM otp_codes WHERE phone=?", (phone,))
    db("INSERT OR IGNORE INTO users(phone, contacts_allowed) VALUES(?,0)", (phone,))
    session["user_phone"] = phone
    session["contacts_prompted"] = False

    user_row = db("SELECT contacts_allowed FROM users WHERE phone=?", (phone,))
    next_url = "/" if (user_row and user_row[0]["contacts_allowed"]) else "/contacts-permission"
    return jsonify({"ok": True, "phone": phone, "next": next_url})


@app.post("/auth/logout")
def logout():
    session.clear()
    return redirect("/login")


@app.get("/contacts-permission")
def contacts_permission_page():
    owner = current_user()
    count = db("SELECT COUNT(*) AS n FROM contacts WHERE owner=?", (owner,))[0]["n"]
    return render_template("contacts_permission.html", user_phone=owner, contact_count=count)


@app.post("/contacts/skip")
def skip_contacts():
    session["contacts_prompted"] = True
    return redirect("/")


@app.post("/contacts/sync")
def sync_contacts():
    owner = current_user()
    incoming = []

    if "vcf" in request.files and request.files["vcf"].filename:
        raw = request.files["vcf"].read().decode("utf-8", errors="ignore")
        incoming.extend(parse_vcard(raw))
    else:
        data = request.get_json(silent=True) or {}
        for item in data.get("contacts", []):
            name = str(item.get("name") or "").strip()
            tels = item.get("tel") or item.get("phones") or []
            if isinstance(tels, str):
                tels = [tels]
            for t in tels:
                p = clean(t)
                if len(p) == 10:
                    incoming.append((p, name or p))

    saved = 0
    for phone, name in incoming:
        db(
            "INSERT OR REPLACE INTO contacts(owner, phone, name) VALUES(?,?,?)",
            (owner, phone, name[:80]),
        )
        saved += 1

    db("UPDATE users SET contacts_allowed=1 WHERE phone=?", (owner,))
    session["contacts_prompted"] = True
    total = db("SELECT COUNT(*) AS n FROM contacts WHERE owner=?", (owner,))[0]["n"]
    return jsonify({"ok": True, "imported": saved, "total": total})


@app.post("/contacts/delete/<phone>")
def delete_contact(phone):
    owner = current_user()
    db("DELETE FROM contacts WHERE owner=? AND phone=?", (owner, clean(phone)))
    return redirect("/")


@app.get("/api/contacts")
def api_contacts():
    owner = current_user()
    rows = db("SELECT phone, name FROM contacts WHERE owner=? ORDER BY name", (owner,))
    return jsonify([dict(r) for r in rows])


@app.get("/")
def home():
    owner = current_user()
    user_rows = db("SELECT contacts_allowed FROM users WHERE phone=?", (owner,))
    contacts_allowed = bool(user_rows and user_rows[0]["contacts_allowed"])
    if not contacts_allowed and not session.get("contacts_prompted"):
        return redirect("/contacts-permission")

    messages = db(
        "SELECT * FROM messages WHERE owner=? OR owner='' ORDER BY name",
        (owner,),
    )
    msg_phones = {m["phone"] for m in messages}
    contacts = db(
        "SELECT phone, name FROM contacts WHERE owner=? ORDER BY name",
        (owner,),
    )
    calls = db(
        "SELECT * FROM calls WHERE owner=? OR owner='' ORDER BY time DESC LIMIT 30",
        (owner,),
    )
    return render_template(
        "index.html",
        user_phone=owner,
        contacts_allowed=contacts_allowed,
        contacts=contacts,
        msg_phones=msg_phones,
        messages=messages,
        calls=calls,
    )


@app.post("/save")
def save():
    owner = current_user()
    default = request.form.get("default") == "on"
    phone = "default" if default else clean(request.form.get("phone"))
    audio = request.files.get("audio")
    if not audio or (not default and len(phone) != 10):
        return "Give a 10-digit number and a recording.", 400
    ext = os.path.splitext(audio.filename)[1].lower()
    if ext not in (".wav", ".mp3"):
        return "Only WAV or MP3 files.", 400
    name = "Everyone else" if default else request.form.get("name", "").strip() or phone
    file = uuid.uuid4().hex + ext
    audio.save(os.path.join(REC, file))
    remove_file(phone)
    db(
        "INSERT OR REPLACE INTO messages(phone, name, file, owner) VALUES(?,?,?,?)",
        (phone, name, file, owner),
    )
    if not default:
        db(
            "INSERT OR IGNORE INTO contacts(owner, phone, name) VALUES(?,?,?)",
            (owner, phone, name[:80]),
        )
    return redirect("/")


def remove_file(phone):
    for row in db("SELECT file FROM messages WHERE phone=?", (phone,)):
        path = os.path.join(REC, row["file"])
        if os.path.exists(path):
            os.remove(path)


@app.post("/delete/<phone>")
def delete(phone):
    owner = current_user()
    for row in db("SELECT file FROM messages WHERE phone=? AND (owner=? OR owner='')", (phone, owner)):
        path = os.path.join(REC, row["file"])
        if os.path.exists(path):
            os.remove(path)
    db("DELETE FROM messages WHERE phone=? AND (owner=? OR owner='')", (phone, owner))
    return redirect("/")


@app.get("/audio/<name>")
def audio_file(name):
    return send_from_directory(REC, name)


@app.post("/twilio/voice")
def voice():
    """Runs when a forwarded call arrives."""
    phone = clean(request.form.get("From"))
    db("INSERT OR IGNORE INTO calls(sid,phone) VALUES(?,?)", (request.form.get("CallSid"), phone))
    rows = (
        db("SELECT file FROM messages WHERE phone=?", (phone,))
        or db("SELECT file FROM messages WHERE phone='default'")
    )
    reply = VoiceResponse()
    if rows:
        reply.play(os.getenv("PUBLIC_URL", "").rstrip("/") + "/audio/" + rows[0]["file"])
    else:
        reply.say("The person you called is busy.")
    reply.say("This call can be recorded. Please leave your message after the beep.")
    reply.record(
        max_length=60,
        play_beep=True,
        action="/twilio/done",
        recording_status_callback="/twilio/recording",
    )
    return str(reply), 200, {"Content-Type": "text/xml"}


@app.post("/twilio/done")
def done():
    reply = VoiceResponse()
    reply.say("Thank you. Goodbye.")
    reply.hangup()
    return str(reply), 200, {"Content-Type": "text/xml"}


@app.post("/twilio/recording")
def recording():
    db(
        "UPDATE calls SET voicemail=? WHERE sid=?",
        (request.form.get("RecordingUrl"), request.form.get("CallSid")),
    )
    return "", 204


@app.get("/voicemail/<sid>")
def voicemail(sid):
    rows = db("SELECT voicemail FROM calls WHERE sid=?", (sid,))
    if not rows or not (rows[0]["voicemail"] or "").startswith("https://api.twilio.com/"):
        abort(404)
    r = requests.get(
        rows[0]["voicemail"] + ".mp3",
        timeout=20,
        auth=(os.getenv("TWILIO_ACCOUNT_SID", ""), os.getenv("TWILIO_AUTH_TOKEN", "")),
    )
    return Response(r.content, r.status_code, mimetype="audio/mpeg")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
