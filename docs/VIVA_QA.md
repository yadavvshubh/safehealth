# SafeHealth — Viva question bank

Prep for the capstone viva. Each question has a short model answer you can say out loud, plus the
file or evidence to point at if the examiner wants proof. Keep answers tied to something you can
reproduce — that is the whole point of the project.

Team: Shubh Yadav (S25MCAG0081), Nischay Bansal (S25MCAG0063).

---

## A. The project in one breath

**Q1. What is SafeHealth, in one sentence?**
A secure clinic management system for a small clinic, built alongside a deliberately weak copy of
itself, so every security control has to block a real, demonstrable attack to earn its place.

**Q2. Why this project? What problem does it solve?**
Small clinics hold the same sensitive patient data as large hospitals but have far weaker defences and
no security team. The AIIMS Delhi ransomware incident of November 2022, where services ran on paper for
about a week, is the motivating case. We wanted to show that prevention, detection and recovery can all
be built with a small, free, well-understood toolset a two-person team can actually maintain.

**Q3. Why build a weak version as well as the secure one?**
Because a control you cannot see working is just a claim. The baseline build lets us run the same
attack twice — it succeeds on the weak build and is blocked on the hardened one — so each control is
backed by before-and-after evidence instead of an assertion.

**Q4. What are the headline results?**
19 of 19 attacks succeed on the baseline and 0 of 19 on the hardened build; 138 automated tests pass;
68 of 68 live attack checks pass on the hardened build; 13 of 13 external checks pass on the public
demo. Security score 0.0/10 baseline, 10.0/10 hardened.

---

## B. Architecture and technology choices

**Q5. What is the tech stack and why?**
Python with Flask and SQLite. Flask is small and transparent, so we understand every line of the
security layer rather than trusting a large framework's defaults. SQLite needs no separate server,
which keeps the prototype easy to run and reason about. The crypto is `argon2-cffi` for hashing,
`cryptography` (Fernet) for field encryption, and `pyotp` for TOTP.

**Q6. Isn't SQLite a toy? Why not MySQL/Postgres?**
For a single small clinic prototype, SQLite is a legitimate choice — it is ACID, file-based and
zero-admin. We are honest about the limits: one requirement, a least-privilege database account, does
not apply to SQLite because it has no user accounts, so we recorded that it is not applicable rather
than ticking the box. For a real multi-user deployment we would move to a server database with a
least-privilege app account.

**Q7. How is the code organised?**
Security concerns are separated into their own modules — `passwords.py`, `mfa.py`, `rbac.py`,
`crypto.py`, `sessions.py`, `audit.py`, `detection.py`, `backup.py`, `fim.py`, `tls.py` — so each
control lives in one place and maps to one requirement. Routes are thin and call into these modules.

---

## C. The twelve security controls (SR1–SR12)

**Q8. Walk me through your controls.**
Twelve requirements, each with code and a test:
- **SR1** Argon2id password hashing + password policy (`passwords.py`)
- **SR2** Account lockout after 5 failures + 10/min rate limit (`detection.py`, `limiter.py`)
- **SR3** TOTP multi-factor authentication for all staff (`mfa.py`)
- **SR4** Server-side role-based access control, default-deny, with object- and field-level checks (`rbac.py`)
- **SR5** Field encryption for clinical data, keys stored outside the database (`crypto.py`)
- **SR6** Parameterised queries only (every `db.execute`)
- **SR7** Input validation and output encoding, Jinja2 auto-escape + CSP (`validators.py`)
- **SR8** Secure sessions: `__Host-` cookie, CSRF tokens, idle/absolute expiry (`sessions.py`)
- **SR9** Tamper-evident, hash-chained audit log (`audit.py`)
- **SR10** Five detection rules raising dashboard alerts (`detection.py`)
- **SR11** Encrypted, offline-capable backups with a tested restore (`backup.py`, `fim.py`)
- **SR12** HTTPS only + security headers (`tls.py`, `_security_headers`)

**Q9. Why Argon2id and not bcrypt or SHA-256?**
SHA-256 is fast and, in the baseline, unsalted — identical passwords give identical hashes and a GPU
cracks them quickly. Argon2id won the Password Hashing Competition and is memory-hard, so it resists
GPU and ASIC cracking. It is salted per user, so two users with the same password get different hashes.

**Q10. How does your MFA work? What is TOTP?**
Time-based one-time password (RFC 6238): the server and an authenticator app share a secret, and both
derive the same 6-digit code from the current 30-second time window. A stolen password alone is not
enough because the attacker also needs the current code. First login forces enrolment.

**Q11. What is the difference between authentication and authorization here, and where is each enforced?**
Authentication is password + TOTP (`auth.py`, `mfa.py`). Authorization is RBAC in `rbac.py`, enforced
**server-side** on every request with default-deny — if a rule does not explicitly allow an action, it
is denied. The baseline enforced it only by hiding links in the UI, which is why a receptionist could
just type the admin URL.

**Q12. Explain object-level vs field-level access control.**
Object-level: a doctor can open only patients assigned to them, so changing the ID in the URL (IDOR)
gives a 403. Field-level: a receptionist sees name, contact and appointments but not diagnosis or
allergies — the sensitive fields are stripped for roles that do not need them.

**Q13. What exactly do you encrypt, and where is the key?**
Diagnosis, allergies, history, notes and prescriptions are stored in `*_enc` columns encrypted with
Fernet (AES-128-CBC + HMAC). The key lives in a key folder outside the database file, so a stolen
database or backup alone cannot be decrypted. `test_backup_key_is_separate` checks they stay apart.

**Q14. Why security headers, and which ones?**
Content-Security-Policy, X-Frame-Options, X-Content-Type-Options (nosniff), Referrer-Policy, and HSTS
over HTTPS. They are a second line of defence: CSP blocks inline scripts even if an XSS slips through,
X-Frame-Options stops clickjacking, nosniff stops MIME confusion.

---

## D. Attacks, the baseline, and the before/after method

**Q15. Which vulnerabilities did you test?**
Nineteen application findings, grouped as injection (SQLi login bypass, UNION hash leak, error
disclosure), authentication (no MFA, no lockout, username enumeration), access control (privilege
escalation, IDOR, field exposure), web/session (stored XSS, CSRF, insecure cookie, session-after-logout,
missing headers), transport/data-at-rest (plain HTTP, plaintext fields, weak hashing), and monitoring
(no alerts, oversized body). Full list in `docs/VULNERABILITY_REGISTER.md`.

**Q16. Pick your most serious finding and explain it end to end.**
**F01 — SQL injection login bypass**, rated Critical. On the baseline, the login query concatenated the
username, so `' OR '1'='1' --` logged us in as admin Mr Sharma with no password: full control of every
record and account. Fixed with parameterised queries (SR6) so the input is treated as data, never SQL.
Retest returns HTTP 401 with no session. Evidence: `login_injection_proof.txt`, screenshots 02 → 04.

**Q17. What is SQL injection and why do parameterised queries stop it?**
SQLi is when user input is interpreted as part of the SQL command. Parameterised queries send the query
structure and the values separately, so the database never parses user input as SQL — the payload
becomes a literal string that simply does not match.

**Q18. Difference between stored and reflected XSS? Which did you have?**
Stored XSS (F10): a script saved in the diagnosis field runs later in the doctor's browser. Reflected
would bounce straight back in a response. We fixed it with Jinja2 auto-escaping (output encoding) plus
CSP; the script now shows as plain text.

**Q19. What is CSRF and how did you stop it?**
Cross-site request forgery tricks a logged-in user's browser into sending a state-changing request. A
forged POST silently changed a diagnosis on the baseline. Fix: a per-session CSRF token required on
every POST (SR8); a request without it gets HTTP 400.

**Q20. What is IDOR?**
Insecure Direct Object Reference: accessing another user's object by guessing or changing its ID. On the
baseline a doctor opened `/patients/1,2,3` regardless of assignment. Fixed with an object-level
ownership check — 403 for anything not assigned to them.

**Q21. How did you get a security score of exactly 0 and 10?**
Each finding is weighted by severity (Critical 5, High 3, Medium 2, Low 1), total 50. The score is
`10 × (1 − remaining weight ÷ total)`. Baseline: all findings work → remaining 50 → 0.0. Hardened: none
work → remaining 0 → 10.0. It is reproducible from the register, not a hand-picked number.

---

## E. VAPT methodology and tools

**Q22. Describe your penetration-testing setup.**
A Kali Linux VM attacking the app on a Windows host over a VirtualBox host-only network
(192.168.56.0/24, no internet). Attacker at 192.168.56.101, target at 192.168.56.1, baseline on one
port and hardened on another, so we attack the same app in both states.

**Q23. Which tools and what did each find?**
`nmap` for open ports and TLS (found plain HTTP on the baseline, and the host's own MySQL ports),
`sqlmap` to confirm the SQL injection, `nikto` for missing headers and the insecure cookie, and a
`curl` loop for the brute-force / lockout test. The paired run is scripted in `vapt/`.

**Q24. Why a curl loop instead of hydra for brute force?**
Hydra kept misreading the app's failed-login response (HTTP 401) as HTTP basic-auth, so a simple curl
loop that posts to the real login form gave cleaner, honest results.

**Q25. You mention a false-positive problem in testing — what happened?**
Our own test scripts were logging in repeatedly and tripping the hardened build's 10/min rate limit, so
later checks ran while logged out and quietly "passed" for the wrong reason. We made the scripts wait
and retry. The lesson: a green result from the wrong cause is more dangerous than a red one.

**Q26. What is the MySQL finding (H01) and why isn't it "fixed"?**
A port scan showed the Windows host exposing MySQL (3306/33060) on the host-only network. That is the
lab host's own configuration; SafeHealth uses SQLite and never touches it. We recorded it as an
out-of-scope, open finding rather than hide it or claim credit for it.

---

## F. Detection, audit log, incident response

**Q27. What are your five detection rules?**
`brute_force` (many failed logins), `suspicious_login` (unusual time/IP), `mass_record_access` (one user
opening many records fast), `privilege_violation` (hitting routes above their role), and
`repeated_authz_failures` (ID tampering / IDOR probing). Each raises an alert on the security dashboard
with evidence. Code in `detection.py`.

**Q28. What makes the audit log "tamper-evident"?**
Each entry stores an HMAC-SHA256 of the previous entry's hash plus its own fields, keyed with a secret
kept outside the database (the audit key, alongside the field key). Editing, deleting or re-ordering any
entry breaks every hash after it, and `python manage.py verify-audit` (or the dashboard button) detects
it. `test_hash_chain_verifies_and_detects_tampering` proves this.

**Q28b. Why HMAC and not a plain SHA-256 chain?**
A plain hash chain only detects naive or accidental edits: an attacker who can write to the database
file could alter an entry and recompute every later hash to produce a valid-looking chain. Keying the
chain with HMAC means forging history needs the secret, which lives outside the DB — so a stolen or
ransomware-encrypted database cannot be silently rewritten. The remaining honest limitation is that the
key sits on the same host; a full production answer adds offline anchoring of the head hash and an
append-only store.

**Q29. On the baseline, attacks raised no alerts — why does that matter?**
Prevention can fail; without detection you never know you were attacked and cannot respond. That is why
SR9/SR10 exist, and why F18 (no alerts) is treated as a High finding in its own right.

**Q30. Walk through your incident playbook.**
Triage on the dashboard → contain (end sessions / isolate the host) → investigate via the audit log and
`verify-audit`, copying the DB as evidence first → eradicate (reset password/MFA, patch, rotate keys) →
recover via the restore runbook → notify (CERT-In within 6 hours, the Data Protection Board with a
detailed report within 72 hours under DPDP Rules 2025) → learn (add to the register, tune thresholds,
add a regression test). Full version in `docs/RUNBOOKS.md`.

---

## G. Backup, restore and the ransomware drill

**Q31. How do backups and restore work?**
`backup.py` makes an encrypted backup with its key kept separate from the data, so a backup alone is
useless to an attacker. The restore is tested, not assumed — `tests/test_backup.py` has six tests.

**Q32. What is the ransomware drill?**
`fim.py` does file-integrity monitoring: if protected files change unexpectedly (the ransomware signal),
it alerts and we restore from the encrypted backup. `test_full_ransomware_drill_meets_targets` checks the
drill restores inside its recovery targets.

---

## H. Deployment and testing

**Q33. Where is the live demo and what did you change to host it?**
The hardened build runs over HTTPS at https://safehealth-demo.onrender.com. The only change for hosting
was a production server (gunicorn) and a proxy-aware setting so the app sees the real client IP and HTTPS
scheme — no security control or threshold was altered, and the full suite still passes. On the free tier
the first load after idle takes about 50 seconds to wake the server.

**Q34. How do you test the live site without the source?**
`vapt/public_check.py` runs 13 external HTTP checks against the public URL: HTTPS with HSTS, security
headers, the secure cookie, a blocked SQL-injection login, and blocked anonymous access. 13/13 pass.

**Q35. How many tests and what kinds?**
138 automated pytest tests (unit and integration of every control), 19 paired VAPT checks (baseline vs
hardened), 68 live attack checks, and 13 external checks on the demo.

---

## I. Limitations and the honest answers

**Q36. Is SafeHealth HIPAA compliant?**
No — and we are careful to say "HIPAA-informed" and "DPDP-aligned", not "compliant". Compliance needs a
formal audit. Our controls map to the HIPAA technical safeguards and DPDP concepts, which is what we
claim.

**Q37. What are the project's limitations?**
It is a lab prototype on synthetic data with a self-signed certificate; SQLite rather than a server DB;
the least-privilege DB account does not apply; and the ransomware drill targets were measured on the
dev machine. We would move to a server database with a least-privilege account and a CA-signed
certificate for any real deployment.

**Q38. If you had more time, what would you do next?**
A production database with least-privilege accounts, a certificate from a trusted authority, and running
the recovery drill on the lab VM from the start with automated evidence-gathering so the report draws
straight from real runs.

**Q39. What was the hardest part?**
Testing honestly. We assumed a passing test meant a working control until we found checks silently
running logged out. After that we refused to trust any result we could not explain to each other.

---

## J. Teamwork

**Q40. Who did what?**
Shubh Yadav led the secure application and data layer — the clinic modules, Argon2id hashing and TOTP
MFA, RBAC, field encryption, parameterised queries, secure sessions and HTTPS. Nischay Bansal led the
cybersecurity and SOC side — the hash-chained audit log, the five detection rules and dashboard, the
Kali penetration testing and the vulnerability register, and the encrypted backups and ransomware drill.
Splitting build from testing meant the person attacking the system had not written it, and we reviewed
each other's work at every stage.

---

## K. Rapid-fire (one-liners to have ready)

- **Default-deny?** If no rule allows it, it is denied.
- **Salt?** Random per-user value so identical passwords hash differently.
- **Why HSTS?** Forces HTTPS so an attacker cannot downgrade to HTTP.
- **Why `__Host-` cookie?** Forces Secure + same-origin path, cannot be set over HTTP or for a parent domain.
- **Idle vs absolute session expiry?** Idle times out after inactivity; absolute caps total session age.
- **Why keys outside the DB?** So a stolen database or backup cannot be decrypted on its own.
- **What stops brute force?** Lockout after 5 failures plus a 10/min rate limit, and a `brute_force` alert.
- **Lowest-severity finding?** F19, oversized request body (Low) → request size limit, returns 413.
- **Most severe?** F01, SQL injection login bypass (Critical).
- **Baseline vs hardened score?** 0.0/10 vs 10.0/10, reproducible from the register.
