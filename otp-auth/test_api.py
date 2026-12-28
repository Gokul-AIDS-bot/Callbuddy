"""End-to-end tests for the WebOTP Flask API. Run: python test_api.py"""
import os
import re
import tempfile
import time
from unittest.mock import patch

import jwt

tmp = tempfile.mkdtemp()
os.environ.update(
    APP_NAME="TestApp",
    APP_DOMAIN="test.example.com",
    SECRET_KEY="s" * 40,
    TWILIO_ACCOUNT_SID="",
    TWILIO_AUTH_TOKEN="",
    TWILIO_FROM="",
    DB_PATH=os.path.join(tmp, "test.db"),
)

import app as a  # noqa: E402

client = a.app.test_client()


def extract_code(sms_body: str) -> str:
    match = re.search(r"@test\.example\.com #(\d{6})$", sms_body)
    assert match, f"SMS body did not match WebOTP format: {sms_body!r}"
    return match.group(1)


def send_and_capture(phone: str):
    captured = []

    def fake_send(to_phone, body):
        captured.append((to_phone, body))
        return True, True

    with patch.object(a, "send_sms", side_effect=fake_send):
        resp = client.post("/send-otp", json={"phone": phone})
    return resp, captured


# 1. Reject invalid phone numbers.
assert client.post("/send-otp", json={"phone": "9876543210"}).status_code == 400
assert client.post("/send-otp", json={"phone": "+01234567"}).status_code == 400
assert client.post("/send-otp", json={"phone": "not-a-phone"}).status_code == 400

# 2. Valid send produces exact WebOTP SMS format ending with "@domain #code".
phone = "+919876543210"
r, sent = send_and_capture(phone)
assert r.status_code == 200
assert len(sent) == 1
assert sent[0][0] == phone
code = extract_code(sent[0][1])
assert sent[0][1] == f"Your TestApp verification code is: {code}.\n\n@test.example.com #{code}"

# 3. Cooldown: second immediate send returns 429 with retry_after.
r_cool, _ = send_and_capture(phone)
assert r_cool.status_code == 429
assert r_cool.get_json()["retry_after"] > 0

# 4. Three wrong attempts delete the OTP and return 429 on the 3rd.
wrong = "000000" if code != "000000" else "111111"
assert client.post("/verify-otp", json={"phone": phone, "otp": wrong}).status_code == 401
assert client.post("/verify-otp", json={"phone": phone, "otp": wrong}).status_code == 401
assert client.post("/verify-otp", json={"phone": phone, "otp": wrong}).status_code == 429
# Even the real code must now be rejected because OTP was deleted.
assert client.post("/verify-otp", json={"phone": phone, "otp": code}).status_code == 400

# 5. Rate-limit credit is stored separately, so deleting OTP does NOT reset cooldown.
r_still_cool, _ = send_and_capture(phone)
assert r_still_cool.status_code == 429

# 6. Expiry check: expired OTP is rejected and removed.
phone_exp = "+919876500002"
r, sent = send_and_capture(phone_exp)
assert r.status_code == 200
exp_code = extract_code(sent[0][1])
with a.get_conn() as conn:
    conn.execute("UPDATE otps SET expires_at = ? WHERE phone = ?", (time.time() - 10, phone_exp))
assert client.post("/verify-otp", json={"phone": phone_exp, "otp": exp_code}).status_code == 400

# 7. Successful login returns a valid HS256 JWT + user; reuse of used code fails.
phone_ok = "+919876500003"
r, sent = send_and_capture(phone_ok)
assert r.status_code == 200
ok_code = extract_code(sent[0][1])

r_login = client.post("/verify-otp", json={"phone": phone_ok, "otp": ok_code})
assert r_login.status_code == 200
body = r_login.get_json()
token = body["token"]
user = body["user"]
assert user["phone"] == phone_ok
decoded = jwt.decode(token, os.environ["SECRET_KEY"], algorithms=["HS256"])
assert decoded["phone"] == phone_ok and decoded["sub"] == str(user["id"])

# Reuse of the already-used code must fail.
assert client.post("/verify-otp", json={"phone": phone_ok, "otp": ok_code}).status_code == 400

# 8. /me with and without a valid token.
assert client.get("/me").status_code == 401
assert client.get("/me", headers={"Authorization": "Bearer bad.token.here"}).status_code == 401
r_me = client.get("/me", headers={"Authorization": f"Bearer {token}"})
assert r_me.status_code == 200
assert r_me.get_json()["user"]["phone"] == phone_ok

print("All tests passed")
