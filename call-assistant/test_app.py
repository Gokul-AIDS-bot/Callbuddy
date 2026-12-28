"""Tests OTP login, contacts permission/sync, saving messages, and call handling.
Run: python test_app.py
"""
import io
import os
import tempfile

os.environ.update(TEST_MODE="1", PUBLIC_URL="http://localhost:5000")
import app as a

tmp = tempfile.mkdtemp()
a.DB = os.path.join(tmp, "t.db")
a.REC = tmp
a.init_db()
c = a.app.test_client()

# 1. Unauthenticated visitors are redirected to login.
r = c.get("/")
assert r.status_code == 302 and "/login" in r.headers["Location"]
assert c.get("/login").status_code == 200

# 2. Request OTP.
r = c.post("/auth/send-otp", json={"phone": "+91 98765 00001"})
assert r.status_code == 200
otp = r.get_json()["test_otp"]
assert len(otp) == 6

# 3. Wrong OTP fails.
assert c.post("/auth/verify-otp", json={"phone": "9876500001", "otp": "000000"}).status_code in (401,)

# 4. Correct OTP logs in and directs to contacts permission.
r = c.post("/auth/verify-otp", json={"phone": "9876500001", "otp": otp})
assert r.status_code == 200
assert r.get_json()["next"] == "/contacts-permission"
assert c.get("/contacts-permission").status_code == 200

# 5. Sync contacts via JSON + vCard (.vcf).
r = c.post("/contacts/sync", json={"contacts": [{"name": "Ravi", "tel": ["+919876543210"]}]})
assert r.status_code == 200 and r.get_json()["imported"] == 1

vcf = b"BEGIN:VCARD\r\nFN:Priya\r\nTEL:+91 91234 56789\r\nEND:VCARD\r\n"
r = c.post("/contacts/sync", data={"vcf": (io.BytesIO(vcf), "contacts.vcf")})
assert r.status_code == 200 and r.get_json()["total"] == 2

contacts = c.get("/api/contacts").get_json()
assert len(contacts) == 2

# 6. Save a message for Ravi and simulate incoming calls.
r = c.post("/save", data={"name": "Ravi", "phone": "9876543210",
                          "audio": (io.BytesIO(b"RIFF"), "m.wav")})
assert r.status_code == 302
r = c.post("/twilio/voice", data={"From": "+919876543210", "CallSid": "1"})
assert b"<Play>" in r.data
r = c.post("/twilio/voice", data={"From": "+911111111111", "CallSid": "2"})
assert b"<Play>" not in r.data and b"busy" in r.data

# 7. Dashboard renders, then logout clears session.
home = c.get("/")
assert home.status_code == 200
assert b"Ravi" in home.data and b"Priya" in home.data

r = c.post("/auth/logout")
assert r.status_code == 302 and "/login" in r.headers["Location"]
assert c.get("/").status_code == 302

print("All tests passed")
