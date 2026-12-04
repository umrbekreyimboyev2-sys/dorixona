# Autentifikatsiya oqimlari

## Umumiy oqim diagrammasi

```mermaid
flowchart TD
    Visitor[Mehmon] --> Register[Ro'yxatdan o'tish]
    Visitor --> Login[Parol bilan kirish]
    Visitor --> Google[Google OAuth: state + PKCE S256 + nonce]
    Register --> Patient[Patient roli]
    Login --> PasswordCheck{Parol va lockout tekshiruvi}
    PasswordCheck -->|Rad| Denied[Kirish rad etiladi va audit]
    PasswordCheck -->|TOTP yoqilgan| TOTP[TOTP yoki backup code]
    PasswordCheck -->|TOTP yo'q| Session[Server sessiyasi yaratiladi]
    TOTP -->|Rad| Denied
    TOTP -->|To'g'ri| Session
    Google --> Claims[OIDC imzo va claim tekshiruvi]
    Claims -->|Noto'g'ri| Denied
    Claims -->|TOTP yoqilgan| TOTP
    Claims -->|To'g'ri| Session
    Session --> Role{Klinik rol / platform admin}
    Role -->|Patient| Own[Faqat o'z retseptlari]
    Role -->|Doctor| Assigned[Biriktirilgan bemor retseptlari]
    Assigned --> DoctorMFA[TOTP bilan retsept yozish]
    Role -->|Pharmacist| Dispense[Aktiv retseptni bir marta berish]
    Role -->|Platform Admin| Admin[Hisoblar, rollar va audit]
    Own --> CSRF[POST amallarida CSRF tekshiruvi]
    DoctorMFA --> CSRF
    Dispense --> CSRF
    Admin --> CSRF
```

## Parol bilan ro‘yxatdan o‘tish va login

1. Ro‘yxatdan o‘tish `name`, `email`, `password` maydonlarini qabul qiladi; rolni
   mijozdan olmaydi va yangi hisobga `patient` beradi.
2. Parol 10–128 belgi va umumiy parollar ro‘yxatidan tashqarida bo‘lishi kerak.
3. Argon2id (`time_cost=2`, `memory_cost=19456`, `parallelism=1`) xeshi saqlanadi.
4. 5 marta noto‘g‘ri login urinishidan keyin hisob 15 daqiqaga bloklanadi.
5. Muvaffaqiyatli login oldingi server sessiyasini bekor qilib, yangi tasodifiy
   token yaratadi. Faqat token xeshi DB’da saqlanadi.
6. TOTP yoqilgan foydalanuvchi login paytida joriy TOTP yoki bir martalik zaxira
   kodini kiritadi.

## Google OAuth 2.0 / OIDC

1. `.env` dagi `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` bo‘lmasa Google login
   yopiq qoladi. `client_secret` faqat lokal muhit sozlamasida bo‘ladi.
2. Ilova tasodifiy `state`, `nonce`, PKCE verifier yaratadi va authorization code
   oqimida `S256` challenge yuboradi; scope `openid email profile`.
3. Callback `state`-ni constant-time taqqoslaydi, verifier bilan code almashadi.
4. Authlib discovery/JWKS yordamida ID token imzosini, `iss`, `aud`, `exp`, `nonce`
   claimlarini tekshiradi. Ilova `email_verified is True` bo‘lmaguncha akkauntni
   bog‘lamaydi.
5. Yangi yoki bog‘lanadigan hisob Google `sub` bilan saqlanadi. Google’dan kirgan
   hisobda TOTP yoqilgan bo‘lsa, sessiya yaratishdan oldin 2FA challenge ko‘rsatiladi.

Testlar Authlib’ning haqiqiy ID-token parserini lokal RSA kalit/JWKS bilan bajaradi.
Bu tashqi Google endpointi yoki haqiqiy credential bilan live OAuth testi emas.

## TOTP

- Foydalanuvchi `/auth/totp/setup` sahifasida QR kodni skanerlaydi; sir va
  faollashtirish holati `TwoFactor` jadvalida saqlanadi, so‘ng TOTP kodini kiritib
  sozlashni tasdiqlaydi.
- 10 ta bir martalik zaxira kod Argon2id bilan xeshlanadi va birinchi ko‘rsatilgandan
  keyin sessiyadan o‘chiriladi.
- Bemor 2FA’ni `/auth/totp/disable` orqali faqat joriy TOTP/zaxira kodi bilan
  o‘chirishi mumkin. Sozlama va zaxira kodlari bekor qilinadi.
- Shifokor 2FA’ni o‘chira olmaydi; retsept yaratishda server yangi TOTP kodini
  tekshiradi.

## Parolni tiklash

1. Javob email ro‘yxatda bor-yo‘qligini oshkor qilmaydi.
2. Tasodifiy tokenning faqat SHA-256 xeshi DB’da, 15 daqiqalik amal muddati bilan
   saqlanadi; foydalanilgach token bir martalik bo‘ladi va sessiyalar bekor qilinadi.
3. Email URL `PUBLIC_ORIGIN` konfiguratsiyasidan olinadi; so‘rovning `Host` sarlavhasi
   link manziliga ta’sir qilmaydi.
4. Xat yuborish uchun `SMTP_HOST`, `MAIL_FROM`; server talab qilsa SMTP login/parol
   kerak. Bu qiymatlarsiz email jo‘natilmaydi.

## Sessiya va CSRF

- `pharmacy_session` cookie: `HttpOnly`, `SameSite=Lax`, HTTPS’da `Secure`.
- DB sessiyasi harakatsizlikda 30 daqiqa, absolyut 12 soatda tugaydi.
- Logout server sessiyasini bekor qiladi; “barcha qurilmalardan chiqish” barcha
  sessiyalarni bekor qiladi.
- Har bir POST CSRF token talab qiladi; sessiya ichidagi token `secrets.compare_digest`
  bilan tekshiriladi.
