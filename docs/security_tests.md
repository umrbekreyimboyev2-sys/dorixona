# T1–T12 xavfsizlik testlari

## Takrorlash

PowerShell:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -p test_security.py -v
```

Testlar `sqlite:///:memory:` yoki vaqtinchalik SQLite faylidan foydalanadi; haqiqiy
foydalanuvchi bazasini o‘zgartirmaydi. Testlarning aniq nomi kerak bo‘lsa:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -p test_security.py -k test_name_fragment -v
```

## Natijalar

| Test | Kutilgan natija | Haqiqiy natija | Holat | Dalil / izoh |
|---|---|---|---|---|
| T1 — boshqa bemor retsepti (IDOR) | 403 yoki 404; ruxsat bekor qilinganda ham kirish to‘xtashi | Bemor boshqa bemor retsepti tafsilotida 404 oladi; shifokor biriktiruvi bekor qilingach retsept ro‘yxatda ko‘rinmaydi va tafsilot 404 qaytaradi | PASS | `test_patient_cannot_read_another_patients_prescription_detail`, `test_doctor_cannot_read_prescription_after_patient_assignment_is_removed`; ro‘yxat va tafsilot query’lari amaldagi biriktiruvni tekshiradi. |
| T2 — bemor admin endpointiga kiradi | 403 va audit yozuvi | 403; `authorization_denied` yozuvi user/IP bilan saqlanadi | PASS | `test_patient_cannot_access_admin_panel_and_denial_is_audited`. |
| T3 — boshqa bemor ma’lumotini o‘zgartirish | 403 yoki 404; ma’lumot o‘zgarmaydi | Noma’lum `PUT /patients/<id>` 404; bemor qiymati o‘zgarmadi | PASS | `test_unknown_patient_mutation_endpoint_is_denied_by_default`; bunday o‘zgartirish route’i mavjud emas. |
| T4 — mass assignment / vertikal rol | Yangi hisob admin bo‘lmaydi; admin roli berilmaydi | `role=admin` ro‘yxatdan o‘tishda e’tiborsiz; domain role endpointi 403 | PASS | `test_password_registration_stores_argon2id_and_rejects_mass_assignment`, `test_domain_role_assignment_cannot_grant_platform_admin`; DB roli faqat uch qiymatli. |
| T5 — brute force | 5-xato urinishdan keyin vaqtinchalik blok | Test 10 noto‘g‘ri urinish yuboradi; blok 5-xatoda 15 daqiqaga o‘rnatilib, ortiqcha urinishlarda oshmaydi | PASS | `test_five_failed_logins_temporarily_lock_account`. |
| T6 — session fixation | Login yangi session ID beradi | Ikkinchi login yangi cookie token berdi; oldingi server sessiyasi bekor qilindi | PASS | `test_login_rotates_and_revokes_existing_session`. |
| T7 — logout va eski cookie | Eski cookie himoyalangan sahifaga kira olmaydi | Eski cookie qayta yuborilganda `/dashboard` 302 login redirect berdi | PASS | `test_logout_revokes_server_side_session`; DB sessiyasi revoked. |
| T8 — OAuth state yo‘q/noto‘g‘ri | Login rad qilinadi | Ikkala holatda callback 400, audit yozuvi yaratildi | PASS | `test_google_callback_rejects_missing_state`, `test_google_callback_rejects_missing_or_mismatched_state`. |
| T9 — soxta ID token / aud | Imzo yoki claim xato bo‘lsa login rad etiladi | Noto‘g‘ri RSA imzo va `aud` callback’da 400; to‘g‘ri lokal JWKS/RS256 token Authlib parserida tekshirildi | PASS | `test_google_callback_rejects_invalid_id_token_signature`, `test_google_callback_rejects_id_token_with_wrong_audience`, `test_google_callback_links_only_cryptographically_verified_identity`. Claim parser `iss`, `aud`, `exp`, `nonce` ni tekshiradi. Token almashinuvi/Google tarmog‘i mock; bu live Google sinovi emas. |
| T10 — open redirect | Tashqi URL’ga redirect bo‘lmaydi | Tashqi `next` bilan login `/dashboard` ga yo‘naltirdi | PASS | `test_login_ignores_external_next_redirect`. |
| T11 — CSRF | CSRF tokenisiz himoyalangan POST rad etiladi | 400; rol o‘zgarmaydi | PASS | `test_csrf_without_token_is_rejected`. |
| T12a — shifokor 2FA’siz yozadi | Rad etiladi | 403; retsept soni o‘zgarmadi | PASS | `test_doctor_without_enabled_totp_cannot_create_prescription`. |
| T12b — bemor ixtiyoriy 2FA | Yoqish/o‘chirish va login tekshiruvi ishlaydi | 10 zaxira kod yaratildi; 2FA’siz login rad, TOTP bilan login ruxsat; o‘chirish joriy kod talab qiladi | PASS | `test_patient_can_enable_optional_totp_and_use_it_at_login`, `test_patient_can_disable_optional_totp_only_with_current_code`. |
| T12c — farmatsevt qayta/parallel berish | Bitta muvaffaqiyat; takroriy so‘rov rad; DB unique | Parallel so‘rovlardan biri 302, ikkinchisi 404; bitta dispense yozuvi va success/denial audit | PASS | `test_concurrent_dispense_requests_succeed_exactly_once`, `test_pharmacist_can_dispense_once_only`, `test_prescription_dispense_table_rejects_duplicate_rows`. |

## Cheklov va dalil doirasi

- 2026-12-03 dagi yakuniy bajarilish: **48 test, 48 PASS** (`unittest discover -s tests -v`).
- Shu kuni xotiradagi DB bilan **15 ta GET route smoke-test** qilindi; 5xx javob
  bo‘lmadi. Bu ishchi DB’ga yozmadi va Google/SMTP xizmatlariga ulanmagan.
- T9 lokal RSA kalit va JWKS bilan Authlib ID-token parserini haqiqiy kriptografik
  tekshiruvdan o‘tkazadi; haqiqiy Google credential yoki Google tarmoq endpointi
  ishlatilmagan.
- SMTP reset URL unit testida SMTP transport mock qilingan; email jo‘natish live
  test qilinmagan.
- T3 endpointi mavjud emas; 404 deny-by-default xatti-harakatini tasdiqlaydi.
