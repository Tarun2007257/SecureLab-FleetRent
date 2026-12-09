# Vulnerable branch: what was planted and how to attack it

This branch has 6 flaws planted on top of the working app. Each is marked in the
code with a `# VULN Vx` comment. Use this file as your attack checklist. After
each attack works here, go to the `secure` branch, confirm the same attack
FAILS, and take an "after" screenshot.

Run `python seed.py` after switching to this branch (passwords are stored as
plain text here, so the secure branch's hashed passwords will not work here
and vice versa).

---

## V1 - SQL Injection (vehicle search) — Vishnu Priyan
File: app.py, the `vehicles()` route.
The search box glues your text straight into a SQL string.

Attack (in the browse page search box, or directly in the URL):
```
/vehicles?q=wagonr%' UNION SELECT user_id,name,email,password_hash,role,1,1,1,1,1,1,1,1 FROM users -- -
```
If it works you will "find" fake vehicles whose brand/model fields actually show
user table data (emails, password hashes) pulled through the UNION.
Simpler proof: search for `' OR '1'='1` and note that every active vehicle
reappears regardless of your search term.

Also try sqlmap against your own localhost:
```
sqlmap -u "http://127.0.0.1:5001/vehicles?q=test" --batch --level=2
```

Fix on `secure` branch: use `Vehicle.brand.ilike(...)` (SQLAlchemy ORM / bound
parameters) instead of an f-string SQL query. The `main`/`secure` branch
already does this — copy that version of the route back.

---

## V2 - Stored XSS (vehicle description) — Sarvajith
File: templates/vehicle_detail.html — description is rendered with `|safe`.

Attack:
1. Log in as an owner, add a vehicle with this description:
   `<script>alert("stored-xss-by-" + document.cookie)</script>`
   (or uncomment the demo row in seed.py and rerun it)
2. Open that vehicle's page as any user (even logged out) — the alert fires.
   This proves the script runs in other people's browsers, which is what makes
   stored XSS dangerous (session cookie theft, in a real attack).

Fix on `secure` branch: remove `|safe` so Jinja2 auto-escapes the text, and
add a `Content-Security-Policy` header.

---

## V3 - IDOR (cancel booking) — Vigneshwaran
File: app.py, `cancel_booking()` — no check that the booking belongs to you.

Attack:
1. Log in as customer1@fleetrent.test, note a booking id that belongs to a
   DIFFERENT customer (check My Bookings as customer2 first, or query MySQL:
   `SELECT booking_id, customer_id FROM bookings;`).
2. While logged in as customer1, open dev tools / Burp and send:
   `POST /cancel-booking/<that other booking id>`
   (easiest: temporarily add a cancel button for any id, or replay the request
   in Burp with the id changed).
3. The booking gets cancelled even though it is not yours.

Fix on `secure` branch: filter by `customer_id=current_user.user_id` as well
as `booking_id` (already done on `main`).

---

## V4 - Broken access control (owner pages) — Vigneshwaran
File: app.py, `role_required()` — the role check was removed, only login is
checked.

Attack:
1. Log in as a CUSTOMER.
2. Visit `/owner/dashboard` and `/owner/add-vehicle` directly in the address
   bar. You should not be allowed in, but on this branch you are.

Fix on `secure` branch: restore the `if current_user.role != role: abort(403)`
check (already done on `main`).

---

## V5 - Weak password storage — Ruthresh Kanna
File: app.py — `generate_password_hash` / `check_password_hash` are replaced
with functions that do nothing (plain text).

Attack / evidence:
```
mysql -u root -p fleetrent -e "SELECT email, password_hash FROM users LIMIT 5;"
```
Show the password_hash column contains the real password in plain text —
compare this screenshot with the same query on `secure`, where it shows a
`pbkdf2:sha256:...` hash instead.

Fix on `secure` branch: use Werkzeug's real `generate_password_hash` /
`check_password_hash` (already done on `main`).

---

## V10 - No brute-force protection + account enumeration — Ruthresh Kanna
File: app.py, `login()` — no rate limit, and the error message tells you
whether the email exists ("No account with that email" vs "Wrong password").

Attack:
1. Use Burp Intruder (or a simple script) against `/login` with a fixed email
   and a wordlist of passwords — there is no lockout, so you can try
   unlimited passwords.
2. Note that the app also leaks which emails are registered, which narrows
   down real accounts before the password-guessing step even starts.

Fix on `secure` branch: add Flask-Limiter (e.g. 5 attempts per minute), use
one generic message ("Email or password is incorrect") for both cases, and
log repeated failures to security_logs.

---

## For your report
For each finding: ID, title, severity (CVSS via the FIRST.org calculator),
OWASP 2021 category, location, steps to reproduce, screenshot, impact, fix
applied, retest result. Keep "before" screenshots from this branch and
"after" screenshots from `secure` side by side.
