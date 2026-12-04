# Dorixona retsept tizimi — xavfsizlik auditi

**Loyiha:** Foydalanuvchilarni boshqarish, 12-variant  
**Audit turi:** manba kodini o‘qish va xavfsizlik regressiya testi  
**Qamrov:** autentifikatsiya, sessiyalar, CSRF, OAuth/OIDC, parollar, TOTP,
rol/ABAC, retseptlar, audit va maxfiy sozlamalarni oshkor qilmaslik.

## Topilma

| # | Severity | File | Lines | Vulnerability | Confidence |
|---|---|---|---|---|---|
| 1 | 🟠 HIGH | `app/routes.py` | 520–530 | Shifokor-bemor biriktiruvi bekor qilingach `GET /prescriptions` ro‘yxati shifokorning avval yozgan bemor retseptlarini ko‘rsatishda davom etardi. Tafsilot endpointi esa biriktiruv yo‘qligida rad qilardi; bu ro‘yxat va ABAC tekshiruvlari orasidagi nomuvofiqlik edi. **Tuzatildi:** ro‘yxat query’si retseptning doctor va patient ID’lari bo‘yicha amaldagi `DoctorPatientAssignment` bilan JOIN qiladi. | 9/10 |

### Tuzatish tekshiruvi

`test_doctor_cannot_read_prescription_after_patient_assignment_is_removed`
regressiya testi biriktiruv bor paytda retsept ko‘rinishini, bekor qilingach
ro‘yxatdan yo‘qolishini va tafsilot endpointi 404 qaytarishini tekshiradi.
Yangi regressiya testi alohida o‘tdi; to‘liq suite **48/48 PASS** natija berdi
(2026-12-03). Tafsilotlar `docs/security_tests.md` da.

## Boshqa ko‘rib chiqilgan nazoratlar

- Parollar Argon2id bilan xeshlanadi; reset tokenlar tasodifiy, xeshlangan,
  bir martalik va muddati cheklangan.
- POST so‘rovlari sessiyaga bog‘langan CSRF token bilan tekshiriladi.
- OAuth oqimi state, nonce, PKCE S256 va Authlib OIDC ID-token tekshiruvlaridan
  foydalanadi.
- Server tomonidagi sessiyalar login vaqtida aylantiriladi, muddati tugaydi va
  bekor qilinadi.
- SQL so‘rovlari SQLAlchemy ORM orqali parametrli quriladi; Jinja template
  autoescaping XSS riskini kamaytiradi.
- Bemor retseptlari egasi bo‘yicha filtrlanadi; farmatsevtning retsept berishi
  shartli update va unique constraint bilan bir martalik.

Audit doirasida boshqa tasdiqlangan zaiflik aniqlanmadi. Bu kod ko‘rigi va
avtomatlashtirilgan testlar natijasi; real Google OAuth/SMTP integratsiyasi,
ishlab chiqarish konfiguratsiyasi, penetratsion test yoki tashqi infratuzilma
auditini anglatmaydi. `.env` dagi maxfiy qiymatlar o‘qilmadi yoki hisobotga
chiqarilmadi.
