# Login Page Security Review — NV ProjectLab Cybersecurity Task

Sadə bir login sisteminin təhlükəsizlik analizi. Layihədə qəsdən zəif yazılmış bir
login tətbiqi, onun üzərində aparılan hücumlar və hər zəifliyin düzəldilmiş versiyası
göstərilir.

> ⚠️ **Qeyd:** Bütün testlər yalnız öz lokal mühitimdə (Kali Linux VM, `127.0.0.1`)
> aparılıb. Heç bir real sayt və ya icazəsiz sistem test edilməyib.

---

## 1. Layihə haqqında

Məqsəd hücum etmək deyil — zəifliyi görmək, riski düzgün qiymətləndirmək və həll yolu
təklif etməkdir. Bunun üçün Python (Flask + SQLite) ilə minimal bir login səhifəsi
yazdım:

- `app_vulnerable.py` — qəsdən zəif versiya (5 zəiflik).
- `app_secure.py` — eyni tətbiqin düzəldilmiş, təhlükəsiz versiyası.
- `brute_force.py` — brute-force hücumunu nümayiş etdirən kiçik skript.

---

## 2. Test mühiti

| | |
|---|---|
| **OS** | Kali Linux (Hyper-V virtual maşın) |
| **Dil / framework** | Python 3, Flask |
| **Database** | SQLite |
| **Alətlər** | Firefox (DevTools), sqlite3, Python `requests` |
| **Zəif tətbiq** | `http://127.0.0.1:5000` |
| **Təhlükəsiz tətbiq** | `http://127.0.0.1:5001` |

### Quruluş

```bash
mkdir ~/login-lab && cd ~/login-lab
python3 -m venv venv
source venv/bin/activate
pip install flask bcrypt requests

# Zəif versiya
python3 app_vulnerable.py        # http://127.0.0.1:5000

# Təhlükəsiz versiya (ayrı terminalda)
python3 app_secure.py            # http://127.0.0.1:5001
```

Test istifadəçiləri: `admin / SuperSecret123` və `ali / sunshine`.

---

## 3. Tapılan zəifliklər və risk səviyyələri

| # | Zəiflik | Risk |
|---|---------|------|
| 1 | SQL Injection | 🔴 Critical |
| 2 | Şifrələrin açıq (hash-siz) saxlanması | 🟠 High |
| 3 | Brute-force qorumasının olmaması | 🟠 High |
| 4 | Cross-Site Scripting (XSS) | 🟡 Medium |
| 5 | Xəta mesajının sızması (Information Disclosure) | 🟡 Medium |
| 6 | HTTPS-in olmaması | 🟡 Medium |

---

### Zəiflik #1 — SQL Injection · Risk: Critical

**Nədir?** İstifadəçinin yazdığı məlumat birbaşa SQL sorğusunun içinə əlavə olunur.
Hücumçu sorğunun quruluşunu dəyişə bilir.

**Zəif kod:**
```python
query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
```

**Hücum:** İstifadəçi adı sahəsinə `admin' --` yazdıqda sorğu belə olur:
```sql
SELECT * FROM users WHERE username = 'admin' --' AND password = '...'
```
`--` SQL-də şərh olduğu üçün şifrə yoxlaması tamamilə yox olur. Nəticədə şifrəni
bilmədən admin hesabına daxil oluram.

![SQL Injection bypass](screenshots/03_sqli_bypass.png)
![Serverdə dəyişən sorğu](screenshots/04_sqli_terminal.png)

**Həll — parameterized query (prepared statement):**
```python
row = c.execute(
    "SELECT username, password_hash FROM users WHERE username = ?",
    (username,)
).fetchone()
```
Burada `?` istifadəçi məlumatını həmişə sadə mətn (data) kimi qəbul edir, heç vaxt
əmr kimi icra etmir. `admin' --` artıq sadəcə mövcud olmayan bir istifadəçi adıdır.

![SQLi bloklandı](screenshots/10_secure_sqli_blocked.png)

---

### Zəiflik #2 — Şifrələrin açıq saxlanması · Risk: High

**Nədir?** Şifrələr database-də olduğu kimi (plaintext) saxlanılır.

**Zəif kod:**
```python
c.execute("INSERT INTO users (username, password) VALUES ('admin', 'SuperSecret123')")
```
Database faylına baxan hər kəs bütün şifrələri görür:
```
1|admin|SuperSecret123
2|ali|sunshine
```
![Açıq şifrələr](screenshots/07_plaintext_passwords.png)

**Niyə təhlükəli?** Database sızarsa (backup, SQL Injection, server breach), bütün
şifrələr dərhal açılır. İstifadəçilər eyni şifrəni başqa saytlarda da işlətdiyi üçün
zərər bu tətbiqlə məhdudlaşmır.

**Həll — bcrypt ilə hashing:**
```python
pw_hash = bcrypt.hashpw(pw.encode(), bcrypt.gensalt()).decode()
# ...
ok = bcrypt.checkpw(password.encode(), row[1].encode())
```
Şifrə geri çevrilə bilməyən hash kimi saxlanır. bcrypt həm "salt" əlavə edir, həm də
qəsdən yavaşdır, bu da brute-force-u çətinləşdirir. Database-də artıq belə görünür:
```
1|admin|$2b$12$Kx9....(uzun hash)
```

---

### Zəiflik #3 — Brute-force qorumasının olmaması · Risk: High

**Nədir?** Sistem səhv cəhdlərin sayına baxmır. Hücumçu limitsiz sayda şifrə yoxlaya
bilir.

**Hücum:** `brute_force.py` skripti bir siyahıdan şifrələri avtomatik yoxlayır və
`ali` hesabının şifrəsini (`sunshine`) tapır:
```
[9] sunshine     --> UGUR! Sifre tapildi
[+] 'ali' hesabinin sifresi: sunshine
[!] Hec bir mane olmadi - brute-force qorumasi yoxdur.
```
![Brute-force](screenshots/08_bruteforce.png)

Server loglarında onlarla cəhd eyni saniyədə, heç bir blok olmadan görünür:
![Brute-force server log](screenshots/09_bruteforce_terminal.png)

**Həll — rate limiting + müvəqqəti kilid:** (ətraflı izah aşağıda, Bölmə 5)
```python
if count >= MAX_ATTEMPTS and now - last < LOCK_SECONDS:
    return page(f"Cox cehd. {wait} saniye gozleyin.")
```
![Brute-force bloklandı](screenshots/13_secure_bruteforce_blocked.png)

---

### Zəiflik #4 — Cross-Site Scripting (XSS) · Risk: Medium

**Nədir?** İstifadəçinin yazdığı məlumat yoxlanmadan səhifəyə yazılır. Hücumçu
JavaScript kodu daxil edə bilir (reflected XSS).

**Zəif kod:**
```python
return page(f"<p>'{username}' üçün giriş uğursuz oldu.</p>")
```

**Hücum:** İstifadəçi adı sahəsinə `<script>alert(1)</script>` yazdıqda brauzer bu
kodu icra edir:
![XSS alert](screenshots/05_xss_alert.png)

**Niyə təhlükəli?** `alert` zərərsizdir, amma real hücumçu eyni yerə qurbanın sessiya
cookie-sini oğurlayan kod yaza bilər (`document.cookie`-ni öz serverinə göndərmək) və
beləcə hesaba şifrəsiz keçə bilər.

**Həll — output escaping:**
```python
safe_name = html.escape(username)
```
`html.escape` `<` simvolunu `&lt;` kimi yazır. Brauzer onu kod kimi yox, adi mətn kimi
göstərir. Düzəldilmiş versiyada XSS işləmir:
![XSS bloklandı](screenshots/12_secure_xss_blocked.png)

---

### Zəiflik #5 — Xəta mesajının sızması · Risk: Medium

**Nədir?** Daxili database xətaları birbaşa istifadəçiyə göstərilir.

**Zəif kod:**
```python
except Exception as e:
    return page(f"Database xətası: {e}")
```
Nəticədə ekranda `near "XSS": syntax error` kimi mesajlar çıxır:
![Xəta sızması](screenshots/06_error_leak.png)

**Niyə təhlükəli?** Bu mesajlar hücumçuya database növü, sorğu quruluşu və zəiflik
haqqında ipucu verir, bu da hücumu asanlaşdırır.

**Həll:** İstifadəçiyə yalnız ümumi mesaj göstərilir; detallı xəta serverdə loga yazılır.
Uğursuz girişdə həmişə eyni cavab verilir:
```python
return page("Istifadeci adi veya sifre yanlisdir.")
```
Bu, həm də hansı istifadəçi adının mövcud olduğunu gizlədir (user enumeration-a qarşı).

---

### Zəiflik #6 — HTTPS-in olmaması · Risk: Medium

**Nədir?** Tətbiq adi HTTP işlədir. Şifrə şəbəkədə açıq mətn kimi ötürülür.

**Niyə təhlükəli?** Eyni şəbəkədəki hücumçu (məs. ümumi Wi-Fi) trafiki tutub şifrələri
oxuya bilər (man-in-the-middle).

**Həll:** İstehsalda tətbiq TLS sertifikatı ilə HTTPS arxasında işlədilməlidir
(məsələn, reverse proxy kimi Nginx + Let's Encrypt). Əlavə olaraq, sessiya cookie-ləri
`Secure` və `HttpOnly` bayraqları ilə işarələnməlidir. Lokal demo mühitində HTTPS
qurulmayıb, lakin istehsal üçün mütləqdir.

---

## 4. Düzəlişlərin xülasəsi

| # | Zəiflik | Həll |
|---|---------|------|
| 1 | SQL Injection | Parameterized query (`?`) |
| 2 | Açıq şifrələr | bcrypt hashing + salt |
| 3 | Brute-force | Rate limiting + müvəqqəti kilid |
| 4 | XSS | `html.escape` (output encoding) |
| 5 | Xəta sızması | Ümumi mesaj, detal serverdə log |
| 6 | HTTPS yoxdur | TLS + Secure/HttpOnly cookie (istehsalda) |

---

## 5. Brute-force üçün düşündüyüm həll

**Sual:** Hücumçu eyni hesaba dəqiqədə 1000 dəfə şifrə yoxlayırsa, istifadəçi təcrübəsini
pozmadan bunun qarşısını necə alardım?

Tək bir tədbir kifayət etmir, ona görə qatlı (layered) yanaşma təklif edirəm:

1. **Rate limiting (hesab + IP üzrə):** Hər istifadəçi/IP üçün müəyyən vaxtda cəhd sayı
   məhdudlaşdırılır (məs. dəqiqədə 5). Bu PoC-də `attempts` lüğəti ilə sadə şəkildə
   tətbiq olunub.

2. **Exponential backoff (artan gecikmə):** Hər səhv cəhddən sonra gözləmə vaxtı artır
   (1s, 2s, 4s, 8s...). Normal istifadəçi 1-2 dəfə səhv edir və bunu demək olar hiss
   etmir, bot isə saniyədə yüzlərlə cəhd edə bilmir.

3. **CAPTCHA:** Yalnız bir neçə səhv cəhddən sonra göstərilir. İlk girişdə göstərilmədiyi
   üçün normal istifadəçi narahat olmur.

4. **Müvəqqəti kilid (tam blok yox):** Çox səhv cəhddə hesab 15 dəqiqəlik kilidlənir,
   həmişəlik bloklanmır. **Tam blok təhlükəlidir**, çünki hücumçu qəsdən başqasının
   hesabını bağlaya bilər (account lockout DoS).

5. **MFA (iki faktorlu doğrulama):** Şifrə tapılsa belə, ikinci faktor (telefon kodu)
   olmadan giriş mümkün deyil.

**İstifadəçi təcrübəsi niyə pozulmur?** Bu tədbirlər yalnız anormal davranışda (çoxlu,
sürətli səhv cəhd) işə düşür. Düzgün şifrə ilə ilk cəhddə giriş edən normal istifadəçi
heç bir gecikmə, CAPTCHA və ya kilidlə qarşılaşmır. Qoruma yalnız botu hədəfləyir.

Bu PoC-də rate limiting + müvəqqəti kilid tətbiq olunub (bax: `app_secure.py`).

---

## 6. Fayl strukturu

```
login-lab/
├── app_vulnerable.py      # zəif versiya (5 zəiflik)
├── app_secure.py          # düzəldilmiş versiya
├── brute_force.py         # brute-force nümayişi
├── README.md              # hesabat (Azərbaycanca)
├── README_EN.md           # hesabat (İngiliscə)
└── screenshots/           # test ekran görüntüləri
```

---

## 7. Nəticə

Sadə bir login səhifəsində belə bir neçə ciddi zəiflik ola bilər. Ən kritiki SQL
Injection-dur: şifrəsiz admin girişinə imkan verir. Lakin bütün zəifliklər standart
təcrübələrlə (parameterized query, hashing, rate limiting, output escaping, ümumi xəta
mesajları, HTTPS) nisbətən asan həll olunur. Əsas prinsip: **istifadəçidən gələn heç bir
məlumata etibar etmə — həmişə yoxla, təmizlə və məhdudlaşdır.**
