# OTP Auth with WebOTP Auto-Read

A complete SMS OTP login system built with Python (Flask, SQLite, PyJWT), Twilio REST API (with console mock fallback), and the browser **WebOTP API** for automatic SMS code reading on Android Chrome.

## Setup

1. Create and activate a virtual environment:
   ```bash
   cd otp-auth
   python -m venv .venv
   # Windows PowerShell:
   .\.venv\Scripts\Activate.ps1
   # macOS / Linux:
   source .venv/bin/activate
   ```
2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
3. Copy `.env.example` to `.env` and fill in your values:
   ```bash
   cp .env.example .env
   ```
4. Run the automated test suite:
   ```bash
   python test_api.py
   ```
5. Start the app:
   ```bash
   python app.py
   ```
   Open `http://localhost:5000`.

## `.env` configuration

| Variable | Where to get it / Purpose |
| --- | --- |
| `APP_NAME` | Your app display name used in the SMS text. |
| `APP_DOMAIN` | Your exact hostname (no `https://`, no path) for the WebOTP `@domain #code` line. Example: `myapp.example.com` or `abc123.ngrok-free.app`. |
| `SECRET_KEY` | Random secret **at least 32 characters** used to HMAC-hash OTPs and sign HS256 JWTs. Generate with `python -c "import secrets; print(secrets.token_hex(32))"`. |
| `TWILIO_ACCOUNT_SID` | Twilio Console → Account Info → Account SID. Leave blank for console mock mode. |
| `TWILIO_AUTH_TOKEN` | Twilio Console → Account Info → Auth Token. Leave blank for console mock mode. |
| `TWILIO_FROM` | Your Twilio SMS-capable phone number in E.164 format (e.g. `+14155550100`). Leave blank for console mock mode. |
| `DB_PATH` | Path to the SQLite database file (default: `otp_auth.db`). |

## Testing with ngrok and Chrome on Android

WebOTP requires **HTTPS** and a domain matching `APP_DOMAIN` in the SMS.

1. Start ngrok pointing at Flask:
   ```bash
   ngrok http 5000
   ```
2. Copy the HTTPS hostname (for example `abcd-1234.ngrok-free.app`) into `APP_DOMAIN` in `.env` and restart `python app.py`.
3. Open `https://abcd-1234.ngrok-free.app` in **Chrome on Android**.
4. Enter your phone number and tap **Send code**.
5. When the SMS arrives, Chrome prompts to allow auto-reading the code and submits it automatically.

## Android Emulator SMS command (`adb`)

When testing on an Android emulator, you can inject a properly formatted WebOTP SMS via `adb`:

```bash
adb emu sms send +15550100 "Your MyApp verification code is: 123456.\n\n@abcd-1234.ngrok-free.app #123456"
```

Replace `MyApp`, `123456`, and `abcd-1234.ngrok-free.app` with your `APP_NAME`, OTP printed in the server console, and `APP_DOMAIN`.

## Production Checklist

- **HTTPS only:** Serve behind TLS (e.g. reverse proxy / managed hosting) and set HSTS. WebOTP will not run on plain HTTP.
- **DLT registration (India):** Register your business entity, header (Sender ID), and exact SMS template on a DLT portal before sending OTPs to Indian mobile numbers.
- **Per-IP rate limits & CAPTCHA:** Add IP-based throttling (e.g. Redis/nginx/Cloudflare) and CAPTCHA/Turnstile on `/send-otp` to prevent SMS pumping and abuse.
- **Production database:** Replace SQLite with PostgreSQL (or another multi-writer database) with connection pooling and backups.
- **Secret management:** Store `SECRET_KEY` and Twilio credentials in your platform's secret manager (AWS Secrets Manager, GCP Secret Manager, Vault, etc.)—never commit `.env`.
- **WSGI server:** Run with Gunicorn/Waitress instead of Flask's development server.
