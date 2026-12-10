# app_vulnerable.py
# QƏSDƏN ZƏİF login tətbiqi — YALNIZ lokal test üçün!
# Burada 5 zəiflik var, hər biri "ZƏİFLİK #" şərhi ilə qeyd olunub.

import sqlite3
from flask import Flask, request

app = Flask(__name__)
DB = "users_vuln.db"


def init_db():
    """Database və 'users' cədvəlini yaradır, 2 test istifadəçisi əlavə edir."""
    conn = sqlite3.connect(DB)
    c = conn.cursor()
    c.execute(
        "CREATE TABLE IF NOT EXISTS users ("
        "id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT)"
    )
    # ZƏİFLİK #2: Şifrələr açıq mətn (hash-siz) saxlanılır
    c.execute("INSERT OR IGNORE INTO users (username, password) VALUES ('admin', 'SuperSecret123')")
    c.execute("INSERT OR IGNORE INTO users (username, password) VALUES ('ali', 'sunshine')")
    conn.commit()
    conn.close()


def page(message=""):
    """Login səhifəsinin HTML-i. message — formanın altında göstərilən mesaj."""
    return f"""<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><title>Zəif Login</title></head>
<body style="font-family:sans-serif; max-width:400px; margin:60px auto;">
  <h2>Login (ZƏİF versiya)</h2>
  <form method="POST" action="/login">
    <p>İstifadəçi adı:<br><input name="username" style="width:100%"></p>
    <p>Şifrə:<br><input name="password" type="password" style="width:100%"></p>
    <button type="submit">Daxil ol</button>
  </form>
  <div style="margin-top:20px">{message}</div>
</body>
</html>"""


@app.route("/")
def index():
    return page()


@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")

    conn = sqlite3.connect(DB)
    c = conn.cursor()

    # ZƏİFLİK #1: SQL Injection
    # İstifadəçinin yazdığı mətn birbaşa SQL sorğusunun içinə yapışdırılır.
    query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
    print("[SQL]", query)  # terminalda sorğunun necə dəyişdiyini görmək üçün

    try:
        user = c.execute(query).fetchone()
    except Exception as e:
        # ZƏİFLİK #5: Daxili xəta mesajı istifadəçiyə göstərilir (məlumat sızması)
        conn.close()
        return page(f"<p style='color:red'>Database xətası: {e}</p>")
    conn.close()

    # ZƏİFLİK #3: Brute-force qoruması yoxdur — limitsiz cəhd etmək olar

    if user:
        return page(f"<p style='color:green'>Xoş gəldin, {user[1]}!</p>")

    # ZƏİFLİK #4: XSS — istifadəçinin yazdığı ad yoxlanmadan səhifəyə yazılır
    return page(f"<p style='color:red'>'{username}' üçün giriş uğursuz oldu.</p>")


if __name__ == "__main__":
    init_db()
    # Yalnız 127.0.0.1 — tətbiq şəbəkəyə açılmır.
    # Qeyd: HTTPS yoxdur, adi HTTP-dir (bu da hesabatda bir zəiflikdir).
    app.run(host="127.0.0.1", port=5000)
