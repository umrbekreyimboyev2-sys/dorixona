# Test va tekshiruv dalillari — 2026-12-03

## Test bajarilishi

**Buyruq (PowerShell):**

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

**Haqiqiy natija:** 48 test, 48 muvaffaqiyatli, 0 muvaffaqiyatsiz.
Yakuniy unittest chiqishi `OK` bilan tugadi. SMTP konfiguratsiyasi yo‘qligi
haqidagi log bitta parol-tiklash testida kutilgan; test o‘tdi.

## Qamrov bo‘yicha xulosa

| Talab | Natija | Dalil |
|---|---|---|
| Ro‘yxatdan o‘tish va Argon2id | PASS | `test_password_registration_stores_argon2id_and_rejects_mass_assignment` |
| Parol siyosati va brute-force cheklovi | PASS | `test_common_and_short_passwords_are_rejected`, `test_five_failed_logins_temporarily_lock_account` |
| CSRF va sessiya aylantirish/bekor qilish | PASS | `test_csrf_without_token_is_rejected`, `test_login_rotates_and_revokes_existing_session`, `test_logout_revokes_server_side_session` |
| RBAC, IDOR va doktor–bemor ABAC | PASS | Bemor egaligi, admin rad etilishi, TOTP va biriktiruv testlari; jumladan biriktiruv olib tashlangandagi yangi regressiya testi |
| TOTP va backup kodlari | PASS | TOTP setup/verify/disable, urinish blokirovkasi va backup kodning bir martalik ishlashi testlari |
| Retseptni bir marta berish | PASS | Takroriy, DB unique va parallel dispense testlari |
| Audit logging | PASS | Ruxsat rad etilishi hamda dispense testlarida audit yozuvlari tekshiriladi |
| OAuth token tekshiruvi | PASS (lokal test) | Authlib parseri lokal RSA/JWKS bilan; Google tarmog‘i va credentiallar mock qilinadi |
| Parol reset | PASS (lokal test) | Token muddati, bir martalik ishlashi, host nazorati va session revocation; SMTP jo‘natish live emas |

## Qo‘shimcha tekshiruvlar

- `python -m compileall -q app tests wsgi.py run.py` — PASS.
- `python -m pip check` — `No broken requirements found`.
- Xotiradagi DB bilan 15 ta GET route tekshirildi; 5xx javob bo‘lmadi. Bu ishchi
  DB’ga yozmadi va tashqi Google/SMTP xizmatlariga ulanmagan.
- Lokal brauzer/HTTP tekshiruvi: bosh sahifa, login, ro‘yxatdan o‘tish — HTTP 200.
  Tekshiruv `127.0.0.1:5001` da bajarildi; 5000-portdagi listener boshqa
  checkout’ga tegishli bo‘lgani uchun unga tegilmadi.

## Cheklovlar

- Haqiqiy Google OAuth credentiallari mavjud emas; live sign-in natijasi yo‘q.
- SMTP host/sender sozlanmagan; live parol-tiklash emaili yuborilmadi.
- Test natijalari faqat yuqorida ko‘rsatilgan buyruq va lokal muhitga tegishli.
- Yakuniy terminal qayta bajarilishida 48 test, 48 muvaffaqiyatli, 0
  muvaffaqiyatsiz natija olindi (`Ran 48 tests in 10.649s`, `OK`).
- S1–S10 screenshotlari alohida public/demo sahifalar va PowerShell terminalidan
  haqiqiy olingan, PNG formatida tekshirilgan va dalil Word nusxalariga qo‘shilgan.
- Hech qanday screenshot yoki live integratsiya dalili to‘qib chiqarilmagan.
