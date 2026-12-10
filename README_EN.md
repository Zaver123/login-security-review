# Login Page Security Review — NV ProjectLab Cybersecurity Task

A security analysis of a simple login system. This project contains a deliberately
vulnerable login app, attacks performed against it, and a fixed (secure) version of
each vulnerability.

> ⚠️ **Note:** All testing was done only in my own local environment (Kali Linux VM,
> `127.0.0.1`). No real website or unauthorized system was tested.

---

## 1. About the project

The goal is not to attack — it is to see the vulnerability, assess the risk correctly,
and propose a fix. For this, I wrote a minimal login page in Python (Flask + SQLite):

- `app_vulnerable.py` — deliberately vulnerable version (5 vulnerabilities).
- `app_secure.py` — the fixed, secure version of the same app.
- `brute_force.py` — a small script that demonstrates the brute-force attack.

---

## 2. Test environment

| | |
|---|---|
| **OS** | Kali Linux (Hyper-V virtual machine) |
| **Language / framework** | Python 3, Flask |
| **Database** | SQLite |
| **Tools** | Firefox (DevTools), sqlite3, Python `requests` |
| **Vulnerable app** | `http://127.0.0.1:5000` |
| **Secure app** | `http://127.0.0.1:5001` |

### Setup

```bash
mkdir ~/login-lab && cd ~/login-lab
python3 -m venv venv
source venv/bin/activate
pip install flask bcrypt requests

# Vulnerable version
python3 app_vulnerable.py        # http://127.0.0.1:5000

# Secure version (in a separate terminal)
python3 app_secure.py            # http://127.0.0.1:5001
```

Test users: `admin / SuperSecret123` and `ali / sunshine`.

---

## 3. Vulnerabilities found and risk levels

| # | Vulnerability | Risk |
|---|---------------|------|
| 1 | SQL Injection | 🔴 Critical |
| 2 | Passwords stored in plaintext (no hashing) | 🟠 High |
| 3 | No brute-force protection | 🟠 High |
| 4 | Cross-Site Scripting (XSS) | 🟡 Medium |
| 5 | Error message leakage (Information Disclosure) | 🟡 Medium |
| 6 | No HTTPS | 🟡 Medium |

---

### Vulnerability #1 — SQL Injection · Risk: Critical

**What is it?** User input is placed directly into the SQL query. An attacker can alter
the structure of the query.

**Vulnerable code:**
```python
query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
```

**Attack:** Entering `admin' --` in the username field turns the query into:
```sql
SELECT * FROM users WHERE username = 'admin' --' AND password = '...'
```
Since `--` is a comment in SQL, the password check disappears entirely. As a result I
log into the admin account without knowing the password.

![SQL Injection bypass](screenshots/03_sqli_bypass.png)
![Modified query on the server](screenshots/04_sqli_terminal.png)

**Fix — parameterized query (prepared statement):**
```python
row = c.execute(
    "SELECT username, password_hash FROM users WHERE username = ?",
    (username,)
).fetchone()
```
Here `?` always treats user input as plain data, never as a command. `admin' --` is now
just a non-existent username.

![SQLi blocked](screenshots/10_secure_sqli_blocked.png)

---

### Vulnerability #2 — Plaintext password storage · Risk: High

**What is it?** Passwords are stored in the database as-is (plaintext).

**Vulnerable code:**
```python
c.execute("INSERT INTO users (username, password) VALUES ('admin', 'SuperSecret123')")
```
Anyone who reads the database file sees every password:
```
1|admin|SuperSecret123
2|ali|sunshine
```
![Plaintext passwords](screenshots/07_plaintext_passwords.png)

**Why dangerous?** If the database leaks (backup, SQL Injection, server breach), all
passwords are exposed immediately. Since users reuse passwords on other sites, the damage
is not limited to this app.

**Fix — hashing with bcrypt:**
```python
pw_hash = bcrypt.hashpw(pw.encode(), bcrypt.gensalt()).decode()
# ...
ok = bcrypt.checkpw(password.encode(), row[1].encode())
```
The password is stored as an irreversible hash. bcrypt adds a salt and is deliberately
slow, which also makes brute-force harder. In the database it now looks like:
```
1|admin|$2b$12$Kx9....(long hash)
```

---

### Vulnerability #3 — No brute-force protection · Risk: High

**What is it?** The system does not track the number of failed attempts. An attacker can
test an unlimited number of passwords.

**Attack:** The `brute_force.py` script automatically tests a list of passwords and finds
the password of the `ali` account (`sunshine`):
```
[9] sunshine     --> SUCCESS! Password found
[+] Password for 'ali': sunshine
[!] No obstacle encountered - no brute-force protection.
```
![Brute-force](screenshots/08_bruteforce.png)

In the server logs, dozens of attempts appear in the same second with no blocking:
![Brute-force server log](screenshots/09_bruteforce_terminal.png)

**Fix — rate limiting + temporary lockout:** (detailed explanation below, Section 5)
```python
if count >= MAX_ATTEMPTS and now - last < LOCK_SECONDS:
    return page(f"Too many attempts. Wait {wait} seconds.")
```
![Brute-force blocked](screenshots/13_secure_bruteforce_blocked.png)

---

### Vulnerability #4 — Cross-Site Scripting (XSS) · Risk: Medium

**What is it?** User input is written to the page without validation. An attacker can
inject JavaScript (reflected XSS).

**Vulnerable code:**
```python
return page(f"<p>Login failed for '{username}'.</p>")
```

**Attack:** Entering `<script>alert(1)</script>` in the username field makes the browser
execute the code:
![XSS alert](screenshots/05_xss_alert.png)

**Why dangerous?** `alert` is harmless, but a real attacker could inject code that steals
the victim's session cookie (`document.cookie` sent to the attacker's server), gaining
access to the account without a password.

**Fix — output escaping:**
```python
safe_name = html.escape(username)
```
`html.escape` converts `<` into `&lt;`. The browser shows it as plain text, not code. In
the secure version XSS no longer works:
![XSS blocked](screenshots/12_secure_xss_blocked.png)

---

### Vulnerability #5 — Error message leakage · Risk: Medium

**What is it?** Internal database errors are shown directly to the user.

**Vulnerable code:**
```python
except Exception as e:
    return page(f"Database error: {e}")
```
This produces on-screen messages such as `near "XSS": syntax error`:
![Error leakage](screenshots/06_error_leak.png)

**Why dangerous?** These messages give the attacker hints about the database type, query
structure and existing vulnerabilities, making the attack easier.

**Fix:** Only a generic message is shown to the user; detailed errors are logged on the
server. Every failed login returns the same response:
```python
return page("Invalid username or password.")
```
This also hides which usernames exist (protection against user enumeration).

---

### Vulnerability #6 — No HTTPS · Risk: Medium

**What is it?** The app uses plain HTTP. The password travels over the network in
cleartext.

**Why dangerous?** An attacker on the same network (e.g. public Wi-Fi) can intercept the
traffic and read passwords (man-in-the-middle).

**Fix:** In production the app must run behind HTTPS with a TLS certificate (e.g. a
reverse proxy such as Nginx + Let's Encrypt). In addition, session cookies should be
marked with the `Secure` and `HttpOnly` flags. HTTPS was not set up in the local demo
environment, but it is mandatory for production.

---

## 4. Summary of fixes

| # | Vulnerability | Fix |
|---|---------------|-----|
| 1 | SQL Injection | Parameterized query (`?`) |
| 2 | Plaintext passwords | bcrypt hashing + salt |
| 3 | Brute-force | Rate limiting + temporary lockout |
| 4 | XSS | `html.escape` (output encoding) |
| 5 | Error leakage | Generic message, details logged on server |
| 6 | No HTTPS | TLS + Secure/HttpOnly cookies (in production) |

---

## 5. My proposed solution for brute-force

**Question:** If an attacker tries 1000 passwords per minute against the same account,
how would I prevent it without hurting the user experience?

A single measure is not enough, so I propose a layered approach:

1. **Rate limiting (per account + IP):** The number of attempts per user/IP in a time
   window is limited (e.g. 5 per minute). In this PoC it is implemented simply with the
   `attempts` dictionary.

2. **Exponential backoff:** After each failed attempt the wait grows (1s, 2s, 4s, 8s...).
   A normal user makes 1-2 mistakes and barely notices, while a bot cannot make hundreds
   of attempts per second.

3. **CAPTCHA:** Shown only after a few failed attempts. Since it is not shown on the first
   login, normal users are not bothered.

4. **Temporary lockout (not permanent block):** After many failures the account is locked
   for 15 minutes, not forever. **A permanent block is dangerous** because an attacker
   could intentionally lock out other people's accounts (account lockout DoS).

5. **MFA (two-factor authentication):** Even if the password is found, login is impossible
   without the second factor (a phone code).

**Why the user experience is not hurt:** These measures only trigger on abnormal behavior
(many fast failed attempts). A normal user who logs in correctly on the first try faces no
delay, CAPTCHA or lockout. The protection targets only the bot.

In this PoC, rate limiting + temporary lockout is implemented (see `app_secure.py`).

---

## 6. File structure

```
login-lab/
├── app_vulnerable.py      # vulnerable version (5 vulnerabilities)
├── app_secure.py          # fixed version
├── brute_force.py         # brute-force demonstration
├── README.md              # report (Azerbaijani)
├── README_EN.md           # report (English)
└── screenshots/           # test screenshots
```

---

## 7. Conclusion

Even a simple login page can contain several serious vulnerabilities. The most critical is
SQL Injection, which allows admin login without a password. However, all vulnerabilities
can be fixed relatively easily with standard practices (parameterized queries, hashing,
rate limiting, output escaping, generic error messages, HTTPS). The core principle:
**never trust any input from the user — always validate, sanitize and rate-limit.**
