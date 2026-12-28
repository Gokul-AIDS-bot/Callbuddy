# Call Assistant
Plays your recorded message to a caller when you are busy.

## Run
1. Install Python 3.10+, then: `pip install -r requirements.txt`
2. Copy `.env.example` to `.env` and set APP_PASSWORD (any username works at login).
3. `python app.py`, then open http://localhost:5000
4. Test without a phone: `python test_app.py`

## Real calls
1. Run `ngrok http 5000` and put the https address in PUBLIC_URL.
2. Create a Twilio account, add its SID and token to `.env`, keep TEST_MODE=0, restart.
3. In the Twilio number settings, set "A call comes in" to PUBLIC_URL/twilio/voice (POST).
4. Forward your phone to that number when busy (phone settings > call forwarding).

## Limits
- Twilio numbers may be unavailable or costly in India, and your SIM may not forward to
  a foreign number. Check this first. Exotel is an Indian option but needs code changes.
- The caller's number may not pass through forwarding on every network.
- Anyone with a recording's long random link can play it.
