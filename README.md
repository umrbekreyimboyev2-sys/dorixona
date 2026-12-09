# Dorixona retsept tizimi — 12-variant

Flask asosidagi o‘quv veb-ilovasi. Uchta klinik rol: **bemor**, **shifokor**, **dorixonachi**. Platform administrator huquqi alohida saqlanadi va klinik ruxsat bermaydi. Telefon raqami asosiy login identifikatori; eski hisoblar telefon administrator tomonidan bog‘lanmaguncha email bilan kira oladi. Yangi bemor hisobi darhol ochiladi, shifokor/dorixonachi so‘rovlari admin tasdig‘igacha faol bo‘lmaydi.

## Ishga tushirish (Windows PowerShell)

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Copy-Item .env.example .env
```

`.env.example` dan ko‘chirilgan `.env` ichida `SECRET_KEY` ni o‘zingiz belgilang; kalitni repozitoriyga qo‘shmang. Administratorni ommaviy ro‘yxatdan o‘tish sahifasidan yaratib bo‘lmaydi. Telefon-only administratorni birinchi marta yaratish uchun quyidagi `bootstrap-admin` CLI oqimidan foydalaning; email talab qilinmaydi va yangi hisob birinchi kirishda parol almashtirish hamda TOTP sozlashdan o‘tadi. `ADMIN_EMAIL`/`ADMIN_PASSWORD` orqali eski email-bootstrap yo‘li moslik uchun saqlangan, lekin telefon-login uchun tavsiya etilmaydi. Google OAuth bo‘sh qolsa, Google orqali kirish o‘chiq bo‘ladi. Parol tiklash xatlari uchun `SMTP_HOST` va `MAIL_FROM` shart; ilova `SMTP_PORT` orqali STARTTLS ishlatadi, server autentifikatsiya talab qilsa `SMTP_USERNAME` va `SMTP_PASSWORD` ni to‘ldiring. Eskiz/SMS yuborish hali ulanmagan; telefon raqami SMS orqali tasdiqlanmaydi.

`PUBLIC_ORIGIN` parol tiklash havolasining ishonchli bazaviy manzili; u so‘rovdagi `Host` sarlavhasidan olinmaydi. Ishlab chiqarishda HTTPS domenini kiriting. `TRUSTED_HOSTS` ga faqat ilovaning domenlarini vergul bilan ajratib kiriting. Lokal ishlatishda quyidagi standart OAuth manzil ishlaydi:

```text
http://localhost:5000/auth/google/callback
```

Keyin:

```powershell
python -m flask --app wsgi:app init-db
python run.py
```

Mavjud SQLite bazasini yangi telefon sxemasiga o‘tkazish uchun, ilovani qayta ishga tushirishdan oldin rejalashtirilgan texnik oynada bazaning zaxira nusxasini yarating va `python -m flask --app wsgi:app migrate-phone-auth` buyrug‘ini bajaring. Migratsiya tranzaksiyada ishlaydi, foydalanuvchi yozuvlari va mavjud indekslarni saqlaydi, eski TOTP holatini `TwoFactor` jadvaliga ko‘chiradi hamda tashqi kalitlarni tekshiradi; xato bo‘lsa rollback qiladi. `init-db` va `create-tables` ham shu sxemani qo‘llaydi. `init-db` mavjud jadval va yozuvlarni o‘chirmaydi: yangi jadvallarni yaratadi, eski `role=admin` yozuvlarini domen `patient` + alohida platform-admin bayrog‘iga ko‘chiradi, `Role`/`UserRole` bog‘lanishlarini to‘ldiradi, eski TOTP maydonlarini `TwoFactor` jadvaliga ko‘chiradi va avval berilgan retseptlar uchun bir martalik berish yozuvlarini backfill qiladi. `python run.py` `run.py` papkasidagi `__main__.py` orqali ilovani ishga tushiradi. WSGI serverlari uchun `wsgi.py` dagi `app` obyektidan foydalaning. Ilova `http://127.0.0.1:5000` manzilida ishga tushadi. Lokal HTTP demoda cookie uchun `COOKIE_SECURE=false`; HTTPS muhitida `COOKIE_SECURE=true` qilib qo‘ying. Maxfiy qiymatlarni `.env` faylida saqlang va repozitoriyga yubormang.

### Vercel + PostgreSQL (Neon/Supabase) ga deploy qilish

Vercel serverless muhitida lokal SQLite fayli saqlanmaydi; shu sabab tashqi PostgreSQL bazasi kerak (`api/index.py` va `vercel.json` tayyorlangan):

1. Neon yoki Supabase da PostgreSQL bazasi yarating va ulanish URL ini oling (`postgresql://...?sslmode=require`).
2. Vercel Project Settings → Environment Variables ga qo‘shing:
   - `SECRET_KEY` — uzun tasodifiy kalit
   - `DATABASE_URL` — PostgreSQL ulanish URL i
   - `COOKIE_SECURE=true`
   - `PUBLIC_ORIGIN=https://<loyiha-nomi>.vercel.app`
   - `TRUSTED_HOSTS=<loyiha-nomi>.vercel.app`
3. Deploydan so‘ng lokal terminaldan bir marta PostgreSQL bazasiga administrator qo‘shish uchun:

```powershell
$env:DATABASE_URL="postgresql://..."
.\.venv\Scripts\python.exe -m flask --app wsgi:app bootstrap-admin --phone "+998 90 123 45 67"
Remove-Item Env:DATABASE_URL
```

### Telefon-only administratorni xavfsiz yaratish

Komandalarni Windows PowerShell’da loyiha papkasidan bajaring. Schema migration komandasi SQLite backup nusxasini yaratadi, nusxani `integrity_check` va foydalanuvchi/retsept qatorlari bilan tekshiradi, so‘ng mavjud foydalanuvchilarga `must_change_password=false` standartli bitta ustun qo‘shadi:

```powershell
.\.venv\Scripts\python.exe -m flask --app wsgi:app migrate-admin-security
```

Yangi kodni 5001-portdagi Flask jarayoniga bir marta yuklagandan keyin, band bo‘lmagan telefon raqami bilan administrator yarating:

```powershell
.\.venv\Scripts\python.exe -m flask --app wsgi:app bootstrap-admin --phone "+998 90 123 45 67"
```

Komanda yana backup yaratadi, telefon boshqa hisobga tegishli yoki administrator allaqachon mavjud bo‘lsa hech kimni o‘zgartirmasdan to‘xtaydi. U parolni bir marta terminalga chiqaradi; parol xeshi Argon2id bilan saqlanadi. Kirish sahifasida **Bemor** rolini tanlab, telefon va vaqtinchalik parol bilan kiring. Birinchi sahifa parolni almashtirishni talab qiladi; undan keyin TOTP sozlash sahifasidagi QR-kodni authenticator ilovasida skanerlang va 6 xonali kod bilan tasdiqlang. TOTP faollashib, o‘nta bir martalik backup kod saqlanmaguncha administrator sahifalari ochilmaydi. Admin roli login/ro‘yxatdan o‘tish formalarida tanlanmaydi.

Authenticator ishlamay qolsa, login sahifasidagi TOTP maydoniga avval saqlangan ishlatilmagan backup kodidan kiriting. TOTP ishlayotgan bo‘lsa, `/auth/totp/setup` sahifasida amaldagi TOTP kodi bilan backup kodlarini yangilash mumkin. Parolni unutgan administrator o‘z telefoniga bog‘langan hisob uchun quyidagicha yangi vaqtinchalik parol oladi; mavjud TOTP saqlanadi:

```powershell
.\.venv\Scripts\python.exe -m flask --app wsgi:app recover-admin --phone "+998 90 123 45 67" --confirm
```

Authenticator ham, backup kodlari ham yo‘qolgan favqulodda holatdagina `--reset-totp` qo‘shing. Komanda faol sessiyalarni bekor qiladi va keyingi kirishda parol almashtirish hamda TOTP’ni qayta sozlashni majbur qiladi:

```powershell
.\.venv\Scripts\python.exe -m flask --app wsgi:app recover-admin --phone "+998 90 123 45 67" --confirm --reset-totp
```

Har bir bootstrap/recovery komandasi SQLite backup yaratadi; fayl yo‘li va vaqtinchalik parol terminalda ko‘rsatiladi. Backup kodlari va vaqtinchalik parolni repozitoriyga yoki chatga yozmang.

## Ruxsatlar matritsasi

| Rol | Retsept ko‘rish | Retsept yozish | Retseptni “berildi” qilish | Boshqa bemor ma’lumoti | Rol boshqarish |
|---|---|---|---|---|---|
| Bemor | Faqat o‘z retseptlari | Yo‘q | Yo‘q | Yo‘q | Yo‘q |
| Shifokor | O‘zi yozgan, hozir biriktirilgan bemorlar retseptlari | Ha, TOTP shart | Yo‘q | Faqat admin biriktirgan bemor | Yo‘q |
| Farmatsevt | Barcha retseptlar | Yo‘q | Ha, faqat `active` holatidan bir marta | Retseptni berish uchun zarur maydonlar | Yo‘q |
| Platform admin | Yo‘q | Yo‘q | Yo‘q | Faqat admin boshqaruvi uchun zarur hisob ma’lumotlari | Uch klinik rolni va platform-admin bayrog‘ini boshqaradi; o‘z huquqini o‘zgartira olmaydi |

**ABAC:** Farmatsevt retseptni faqat `status == active` bo‘lganda va yagona `PrescriptionDispense` yozuvi mavjud bo‘lmaganda `dispensed` holatiga o‘tkaza oladi. Shartli `UPDATE`, tranzaksiya va `prescription_id` unique constraint parallel/takroriy berishni to‘xtatadi. Bemorning retseptlari bemor ID bo‘yicha filtrlanadi. Shifokor faqat hozir admin unga biriktirgan bemorlar uchun yozgan retseptlarini ko‘ra oladi; biriktiruv bekor qilinsa, ro‘yxat va tafsilotdan ham kirish darhol olinadi. Yozishdan oldin TOTP yoqilgan va joriy kod to‘g‘ri bo‘lishi shart.

## Amalga oshirilgan xavfsizlik nazoratlari

- Argon2id parol xeshi, 10 belgilik minimal uzunlik va kichik keng tarqalgan parollar ro‘yxati.
- Besh xato parol urinishidan keyin 15 daqiqalik vaqtinchalik blok.
- Google OAuth 2.0/OIDC: authorization code, PKCE S256, state, nonce, Authlib orqali ID token imzo/JWKS va claim tekshiruvi; faqat `email_verified` tasdiqlangan akkaunt bilan ulash.
- Server tomonidagi sessiya: yangi random cookie tokenining DB’da faqat SHA-256 xeshi, login rotatsiyasi, 30 daqiqa harakatsizlik / 12 soat absolyut muddat, yakka/all-session logout.
- Cookie `HttpOnly`, `SameSite=Lax`; HTTPS’da `Secure`.
- TOTP (PyOTP), 10 ta bir martalik xeshlangan zaxira kod; bemor uchun ixtiyoriy, retsept yozuvchi shifokor va platform administrator uchun majburiy.
- Bemor 2FA’ni joriy TOTP kodi bilan o‘chirishi mumkin; shifokor va platform admin bu bemor oqimidan foydalana olmaydi.
- O‘zbekiston raqami `+998 XX XXX XX XX` formatida normallashtiriladi; login paytida foydalanuvchi tanlagan rol serverdagi roli bilan solishtiriladi.
- Shifokor/dorixonachi ro‘li faqat administrator tasdig‘idan keyin faollashadi; telefonni mavjud hisobga bog‘lash adminning yaqinda tasdiqlangan TOTP sessiyasini talab qiladi.
- Bir martalik, 15 daqiqali parol tiklash tokeni; javob account bor-yo‘qligini oshkor qilmaydi. Telefon orqali SMS tiklash Eskiz ulanmaguncha mavjud emas; ixtiyoriy tiklash emaili ishlatiladi.
- Har bir POST uchun CSRF token; host allowlist, konfiguratsiyadagi reset URL, rol va obyekt darajasidagi server tekshiruvi.
- Admin foydalanuvchilarni bloklashi va amaldagi server sessiyalarini ko‘rishi mumkin.
- Auditda vaqt, user/actor ID, IP va natija bor; parol, TOTP, session va reset tokenlari logga yozilmaydi.

## Tekshiruv

```powershell
python -m unittest discover -s tests -v
```

Avtomatik testlar parol xeshlash/ro‘yxatga olish, lockout, cookie va logout, IDOR, rol oshirish, shifokor TOTP, TOTP yoqish/o‘chirish, TOTP urinish blokirovkasi va zaxira kodining bir martalik ishlashi, bir vaqtdagi retsept berish, CSRF, reset host, OAuth state hamda haqiqiy RSA imzoli ID tokenning `iss`/`aud`/`exp`/`nonce` tekshiruvlarini qamraydi. Natijalar va takrorlash buyruqlari [docs/security_tests.md](./docs/security_tests.md) faylida:

| Test | Kutilgan natija |
|---|---|
| T1/T3 — boshqa bemor retsepti ID’si | Ro‘yxatda ko‘rinmaydi; o‘zgartirish endpointi ruxsat bermaydi |
| T2 — bemor admin endpointiga kiradi | 403 va audit |
| T4 — ro‘yxatdan o‘tishda `role=admin` qo‘shish | Maydon e’tiborsiz; yangi hisob `patient` |
| T5 — noto‘g‘ri parolni 5 marta yuborish | Hisob 15 daqiqaga bloklanadi |
| T6 — login oldi/keyingi cookie | Login yangi server sessiyasi va yangi cookie beradi |
| T7 — logoutdan keyin eski cookie | Himoyalangan sahifa login sahifasiga yo‘naltiradi |
| T8 — OAuth state yo‘q/noto‘g‘ri | Callback 400 bilan rad etiladi |
| T9 — soxta ID token/signature | Authlib tokenni rad etadi; login bo‘lmaydi |
| T10 — tashqi `next`/redirect URL | Ilova tashqi yo‘naltirish parametridan foydalanmaydi |
| T11 — CSRF tokenisiz rol o‘zgartirish | 400, rol o‘zgarmaydi |
| T12 — retseptni ikkinchi marta berish | 404/rad; retsept holati o‘zgarmaydi, audit yoziladi |

## Hujjatlar

- [Ruxsatlar matritsasi](./docs/permissions_matrix.md)
- [ABAC qoidalari](./docs/ABAC.md)
- [Autentifikatsiya oqimlari](./docs/auth_flows.md)
- [ER diagramma](./docs/ER_diagram.md)
- [T1–T12 xavfsizlik testlari](./docs/security_tests.md)
- [Xavfsizlik auditi](./SECURITY-REVIEW.md)
- [Demo ssenariysi](./docs/demo_script.md)
- [10–15 betlik Word hisoboti uchun texnik materiallar](./docs/report_materials.md)

## Topshiriq bo‘yicha topshirishdan oldin

- Google Cloud Console’da OAuth client yaratib, `.env` dagi client ID/secret va callback URL bilan haqiqiy Google loginni brauzerda sinang.
- SMTP qiymatlarini qo‘yib, parolni tiklash xati kelishini tekshiring.
- Jonli Google/SMTP xizmatlari sozlanmagan bo‘lsa, ularning haqiqiy tashqi sinovlari bajarilmagan hisoblanadi.
- Brauzer screenshotlari/HTTP dalillarini to‘plab, 10–15 betlik yakuniy Word hisobot va 5–7 daqiqalik demo videosini tayyorlang.
- Repozitoriy uchun kamida 15 ta mazmunli commit tayyorlang; `.env` faylini va maxfiy qiymatlarni yubormang.

## Muhim chegaralar

Bu o‘quv namunasidir, real tibbiy ma’lumot saqlash uchun mo‘ljallanmagan. Ishlab chiqarishdan avval HTTPS, kuchli `SECRET_KEY`, xavfsiz SMTP, zaxira nusxa, ma’lumotlarni saqlash siyosati va batafsil xavfsizlik tekshiruvini sozlang. Maxfiy qiymatlarni repozitoriyga joylamang.
