import sqlite3
import time
import html
import bcrypt
from flask import Flask, request

app = Flask(__name__)
DB = "users_secure.db"

attempts = {}
MAX_ATTEMPTS = 5
LOCK_SECONDS = 30


def init_db():
    conn = sqlite3.connect(DB)
    c = conn.cursor()
    c.execute("CREATE TABLE IF NOT EXISTS users ("
              "id INTEGER PRIMARY KEY, username TEXT UNIQUE, password_hash TEXT)")
    for uname, pw in [("admin", "SuperSecret123"), ("ali", "sunshine")]:
        row = c.execute("SELECT id FROM users WHERE username=?", (uname,)).fetchone()
        if not row:
            pw_hash = bcrypt.hashpw(pw.encode(), bcrypt.gensalt()).decode()
            c.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)",
                      (uname, pw_hash))
    conn.commit()
    conn.close()


def page(message=""):
    return f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Tehlukesiz Login</title></head>
<body style="font-family:sans-serif; max-width:400px; margin:60px auto;">
  <h2>Login (TEHLUKESIZ versiya)</h2>
  <form method="POST" action="/login">
    <p>Istifadeci adi:<br><input name="username" style="width:100%"></p>
    <p>Sifre:<br><input name="password" type="password" style="width:100%"></p>
    <button type="submit">Daxil ol</button>
  </form>
  <div style="margin-top:20px">{message}</div>
</body></html>"""


@app.route("/")
def index():
    return page()


@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    ip = request.remote_addr
    key = (ip, username)
    now = time.time()

    if key in attempts:
        count, last = attempts[key]
        if count >= MAX_ATTEMPTS and now - last < LOCK_SECONDS:
            wait = int(LOCK_SECONDS - (now - last))
            return page(f"<p style='color:orange'>Cox cehd. {wait} saniye gozleyin.</p>")
        if now - last >= LOCK_SECONDS:
            attempts[key] = [0, now]

    conn = sqlite3.connect(DB)
    c = conn.cursor()
    row = c.execute("SELECT username, password_hash FROM users WHERE username = ?",
                    (username,)).fetchone()
    conn.close()

    ok = False
    if row:
        ok = bcrypt.checkpw(password.encode(), row[1].encode())

    if ok:
        attempts.pop(key, None)
        safe = html.escape(row[0])
        return page(f"<p style='color:green'>Xos geldin, {safe}!</p>")

    cnt = attempts.get(key, [0, now])[0] + 1
    attempts[key] = [cnt, now]
    return page("<p style='color:red'>Istifadeci adi veya sifre yanlisdir.</p>")


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5001)
