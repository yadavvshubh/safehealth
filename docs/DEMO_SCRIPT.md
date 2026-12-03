# Demo script (10–15 minutes)

A click-path and talking points for the live demonstration and the recorded fallback. Deliverable
support for WBS 8.3. Keep both builds seeded and running before you start.

- **Hardened:** `python run.py` → https://127.0.0.1:5443 (or the public demo, https://safehealth-demo.onrender.com)
- **Baseline (vulnerable):** in `SafeHealth-baseline`, `python run.py` → http://127.0.0.1:5444
- **Logins:** local builds print passwords to `instance/demo_credentials.txt`; the public demo uses the
  shared password `SafeHealthDemo2026`. For a login code without a phone, run `python manage.py lab-totp <user>`.

Record at 1080p, one browser window, both builds in separate tabs. Aim for about 90 seconds per section.

## 0. Opening (1 min)

"SafeHealth is a secure clinic system built around four stages — prevent, detect, respond, recover.
To show the security working, we built two versions: a deliberately weak baseline, and the hardened
build. I'll run the same attacks against both."

Show the two tabs side by side: the red "VULNERABLE BASELINE" banner vs the plain hardened login.

## 1. Prevent — SQL injection (2 min)

1. **Baseline** login. Username `' OR '1'='1' --`, any password → logged in as the admin, no password.
   Say: "The baseline builds its SQL by joining strings, so this bypasses the login entirely."
2. **Hardened** login. Same input → "Invalid username or password" (HTTP 401).
   Say: "The hardened build uses parameterised queries, so the input is treated as a username, not code."

## 2. Prevent — second factor (1 min)

On the hardened build, log in as `meera` with the correct password → the verification-code step appears.
Say: "A correct password only reaches step two. Every staff account needs a one-time code, so a stolen
password alone is not enough." Enter the code (authenticator app, or `manage.py lab-totp meera`).

## 3. Prevent — access control (IDOR) (1.5 min)

Logged in as a doctor on the hardened build, open one of your patients, then change the patient number
in the URL to one not assigned to you → 403, "this attempt has been logged." Compare with the baseline,
where the same change opens another patient's full record.

## 4. Prevent — stored XSS and data at rest (2 min)

1. In a patient's diagnosis field, save `<script>alert('xss')</script>`. On the **baseline** it runs; on
   the **hardened** build it shows as text (the content-security policy blocks inline scripts).
2. Optional, strong: open each build's `instance/safehealth.db` in a text viewer. The baseline shows
   "Type 2 diabetes" in clear; the hardened file shows only Fernet ciphertext (`gAAAA…`).

## 5. Detect and respond (2 min)

Log in as `sharma` (admin) on the hardened build → **Security dashboard**. Point out the alerts raised by
the attacks you just ran: a brute-force lockout, a privilege violation, a login from a new IP — each with
its automatic response. Click **Verify audit chain** to show the log is intact and tamper-evident.

## 6. Recover (1.5 min)

On the host, run the ransomware drill (`python manage.py drill --yes`), or show `instance/drill_report.json`.
Say: "A simulated ransomware attack scrambles the files; the system detects it in about half a second and
restores from the last encrypted backup in about a tenth of a second, then verifies the audit chain.
Our targets were 30 minutes to restore and 24 hours of data loss; both are met with huge margin."

## 7. Close (1 min)

"Same attacks, two builds: 19 of 19 succeed on the baseline, 0 of 19 on the hardened build. 138 automated
tests pass, 68 live checks pass, and the hardened build is live on the public internet. Prevent, detect,
respond, recover — all demonstrated. Happy to take questions."

## Recording the fallback

Capture the same seven sections to a screen recording as a backup in case the live demo cannot run. Keep
it under about twelve minutes. A short silent screen capture plus the slide notes as narration is enough.
