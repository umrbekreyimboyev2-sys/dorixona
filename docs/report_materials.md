# Yakuniy Word hisoboti uchun texnik materiallar

Quyidagi tarkibni Word hujjatiga ko‘chirib 10–15 betlik hisobot tayyorlash mumkin.
Bu materiallar to‘plami; u `.docx` fayli yoki live tashqi servis dalili emas.

## Tavsiya etilgan sahifa taqsimoti

1. Muqova: fan, 12-variant, loyiha nomi, guruh, muallif.
2. Variant va muammo ta’rifi.
3. Tahdid modeli va xavfsizlik maqsadlari.
4. Uch klinik rol va platform admin chegarasi.
5. Ruxsatlar matritsasi (`permissions_matrix.md`).
6. ABAC formal qoidalari (`ABAC.md`).
7. Ro‘yxatdan o‘tish/login va sessiya oqimi (`auth_flows.md`).
8. Google OAuth + PKCE, claim va nonce tekshiruvi; live test cheklovlari.
9. TOTP, shifokor majburiy 2FA va bemor ixtiyoriy 2FA.
10. Parol tiklash, CSRF va audit.
11. ER diagramma va jadvallar, jumladan `Roles`/`UserRoles`/`TwoFactor` (`ER_diagram.md`).
12. Retsept create/detail/dispense va parallel request invariantlari.
13. Muhim kod fragmentlari va izohlar.
14. T1–T12 testlar, buyruqlar va natijalar (`security_tests.md`).
15. Xavfsizlik auditi topilmasi va tuzatish (`SECURITY-REVIEW.md`), tashqi
    sozlamalar, xulosa va keyingi ishlar.

## Muhim kod qoidalari

- Parollar Argon2id bilan xeshlanadi; foydalanuvchi roli formadan olinmaydi.
- Google claimlar Authlib OIDC ID-token parserida JWKS imzosi, issuer, audience,
  expiry va nonce bilan tekshiriladi.
- Reset link `PUBLIC_ORIGIN` dan quriladi; `TRUSTED_HOSTS` noto‘g‘ri Host’ni rad etadi.
- Doktor retsepti faqat biriktirilgan bemor uchun, TOTP kodini server tekshirgach
  yaratiladi.
- Farmatsevtning dispensing so‘rovi `status == active` compare-and-set, tranzaksiya
  va unique `PrescriptionDispense.prescription_id` orqali himoyalanadi.
- Platform admin `is_platform_admin` ustunida saqlanadi; u clinical endpointlardan
  rad etiladi.
- Klinik rollar `Role` / `UserRole` da saqlanadi; eski `User.role` ustuni bilan
  init migration va admin yangilash tranzaksiyasida sinxronlanadi.
- Shifokorning retsept ro‘yxati va tafsilotlari faqat bemor bilan amaldagi
  `DoctorPatientAssignment` mavjud bo‘lsa ko‘rinadi; biriktiruv bekor qilinganda
  avvalgi retseptlarga kirish ham bekor qilinadi.

## Dalilni qayd etish

Har bir T-test uchun sanani, buyruqni, HTTP statusni, tegishli audit hodisasini va
test nomini kiriting. Real email manzili, token, parol, TOTP seed yoki `SECRET_KEY`
ni hisobotga qo‘shmang. Hozirgi avtomatik dalillar `tests/test_security.py` va
`docs/security_tests.md` da; live Google/SMTP dalilini faqat haqiqiy credential bilan
alohida o‘tkazing.
