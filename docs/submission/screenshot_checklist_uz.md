# S1–S10 screenshot checklisti

## Tekshiruv holati

**Holat: S1–S10 yakunlandi.** S1–S3 haqiqiy ommaviy sahifalardan, S4–S9 esa
alohida demo muhitidagi sun’iy hisoblar va retseptlardan olindi. S10 uchun
ma’lum test buyrug‘i alohida PowerShell terminalida bir marta bajarildi:
48 test o‘tdi, yakunda `OK` chiqdi. Terminal tasviri oynaning o‘zidan olindi;
faqat terminalni qoldirib crop qilindi. Barcha PNG fayllar o‘qilishi tekshirildi.

S1–S3 kadrlarida brauzer address bar’i yo‘q; ular `127.0.0.1:5001` dan olingan.
S4–S9 kadrlaridagi demo hisoblari va retseptlar ajratilgan demo DB’da, ilova
`127.0.0.1:5002` da ishlagan. Demo rasmlarida haqiqiy bemor ma’lumoti yo‘q.

Original hisobot o‘zgartirilmagan. S1–S10 tasvirlari final hisobot va alohida
dalil nusxasiga joylandi: `dorixona_retsept_tizimi_yakuniy_hisobot_uz_final.docx`
va `dorixona_retsept_tizimi_yakuniy_hisobot_uz_final_evidence.docx`.

## Kerakli kadrlar

| ID | Tavsiya etilgan fayl nomi | Ilovadagi sahifa/amal | Kadrda ko‘rinishi kerak | Maxfiylik / qayd | Holat |
|---|---|---|---|---|---|
| S1 | `S01_home.png` | `GET /` — bosh sahifa | Loyiha sarlavhasi va himoya qatlamlari | URL: `http://127.0.0.1:5001/`; address bar kadrga kirmagan. | **MAVJUD — tekshirildi** |
| S2 | `S02_register.png` + `S02_register_form.png` | `GET /auth/register` | Ro‘yxatdan o‘tish sarlavhasi va bo‘sh ism/email/parol formasi | Hech narsa kiritilmagan; ikkita kadr yuqori va forma qismini ko‘rsatadi. | **MAVJUD — tekshirildi** |
| S3 | `S03_login.png` + `S03_login_form.png` | `GET /auth/login` | Login sarlavhasi, bo‘sh email/parol/TOTP maydonlari va tugma | Credential, autofill yoki password manager yo‘q. | **MAVJUD — tekshirildi** |
| S4 | `S04a_admin_roles.png` + `S04b_admin_assignment.png` | Demo platform admin bilan `GET /admin/users` | Rol boshqaruvi va doctor–patient assignment jadvali | Sun’iy demo hisoblari; faqat rol ko‘rildi, hech narsa o‘zgartirilmadi. | **MAVJUD — tekshirildi** |
| S5 | `S05_totp_enabled.png` | Demo doctor bilan `GET /auth/totp/setup` | TOTP yoqilganligi haqidagi tasdiq banneri | QR, seed va backup kod ko‘rinmaydi. | **MAVJUD — tekshirildi** |
| S6a | `S06a_prescription_form.png` | Demo doctor bilan `GET /prescriptions` | Yangi retsept formasi va bo‘sh TOTP maydoni | Sun’iy demo sessiya; TOTP kodi kiritilmagan. | **MAVJUD — tekshirildi** |
| S6b | `S06b_prescription_created.png` | Sun’iy demo ma’lumot bilan retsept yaratish | Yangi retsept, holati, demo bemor va dori | Ajratilgan demo DB; haqiqiy bemor ma’lumoti emas. | **MAVJUD — tekshirildi** |
| S7 | `S07_access_denied.png` | Boshqa demo patient bilan `GET /prescriptions/<id>` | Ilovaning haqiqiy 404 javobi | Rasmda bemor/retsept tafsiloti yo‘q. | **MAVJUD — tekshirildi** |
| S8a | `S08a_dispense_success.png` | Demo pharmacist bilan faol retseptni bir marta berish | Ilovaning “Retsept berildi deb belgilandi” muvaffaqiyat xabari | Demo ma’lumot; cookie va CSRF token ko‘rinmaydi. | **MAVJUD — tekshirildi** |
| S8b | `S08b_dispense_repeat_rejected.png` | Shu demo retseptni ikkinchi marta berishga urinish | Ilovaning haqiqiy “Not Found / avval berilgan” rad javobi | Takroriy amal faqat demo DB’da bajarilgan. | **MAVJUD — tekshirildi** |
| S9 | `S09_audit_log.png` + `S09_audit_events.png` | Demo admin bilan `GET /admin/audit` | Audit sahifasi va create/dispense/denied hodisalari | Demo ID va `127.0.0.1`; parol, token va TOTP ma’lumoti yo‘q. | **MAVJUD — tekshirildi** |
| S10 | `S10_unittest_48_pass.png` | PowerShell’da test buyrug‘ini bajarish | Haqiqiy terminaldagi `Ran 48 tests` va `OK` | Haqiqiy PowerShell terminali; ortiqcha desktop fonisiz. | **MAVJUD — tekshirildi** |

### Qayerga saqlash

Screenshotlar `docs/submission/screenshots/` ichida saqlanadi. S4 uchun
`S04_admin_roles_assignment.png` qo‘shimcha, katta kadr ham mavjud; hisobotda
tekshirilgan va aniq ko‘rinadigan `S04a` hamda `S04b` kadrlaridan foydalaniladi.
S8 va S9 da alohida ikki kadr ishlatiladi. S10 PNG ham mavjud va hisobotga
qo‘shilgan.

## Har bir kadr uchun aniq qadamlar

### S1 — bosh sahifa — **MAVJUD**

1. Brauzerda `http://127.0.0.1:5001/` ni oching.
2. Sarlavha va “Himoya qatlamlari” bo‘limi ko‘rinadigan yuqori viewportni
   suratga oling.
3. Fayl: `screenshots/S01_home.png`. Ilova ochiq; address bar screenshot tool
   capture’ga kirmagan.

### S2 — ro‘yxatdan o‘tish — **MAVJUD**

1. `http://127.0.0.1:5001/auth/register` ni oching. Hech qanday qiymat
   kiritmang.
2. Yuqori qismdan “Bemor sifatida ro‘yxatdan o‘tish” sarlavhasini oling:
   `screenshots/S02_register.png`.
3. Sahifani pastga scroll qilib, bo‘sh ism/email/parol maydonlari va “Hisob
   yaratish” tugmasini oling: `screenshots/S02_register_form.png`.

### S3 — login — **MAVJUD**

1. `http://127.0.0.1:5001/auth/login` ni oching. Login qilmang va qiymat
   kiritmang.
2. Sarlavha va bo‘sh formaning yuqori qismini oling:
   `screenshots/S03_login.png`.
3. Pastga scroll qilib bo‘sh email/parol/TOTP maydonlari va “Kirish” tugmasi
   ko‘rinadigan kadrni oling: `screenshots/S03_login_form.png`.

### S4 — admin rollari va assignment — **MAVJUD**

1. Faqat ajratilgan demo DB’dagi platform admin hisobiga kiring.
2. `http://127.0.0.1:5002/admin/users` ni oching; hech qanday rol yoki
   assignment’ni o‘zgartirmang.
3. Rol jadvalining ko‘rinadigan qismini `S04a_admin_roles.png` sifatida, pastdagi
   biriktiruv jadvalini `S04b_admin_assignment.png` sifatida oling.
4. Demo bo‘lmagan ism/email ko‘rinsa, suratga olmang. Olingan kadrlar faqat
   `Demo Administrator`, `Demo Doctor` va `Demo Patient A` ni ko‘rsatadi.

### S5 — doctor TOTP holati — **MAVJUD**

1. Demo doctor hisobida login qiling va
   `http://127.0.0.1:5002/auth/totp/setup` ni oching.
2. TOTP setup jarayonini oldindan bajaring. QR/secret hamda bir martalik backup
   kodlar chiqadigan sahifani suratga olmang va ulashmang.
3. Backup kodlar ko‘ringan sozlash oqimidan chiqing; sahifani qayta ochib faqat
   “TOTP 2FA yoqilgan” bannerini oling. Saqlangan `S05_totp_enabled.png` da
   QR/seed yoki kod ko‘rinmaydi.

### S6a/S6b — retsept yaratish — **MAVJUD**

1. Demo doctor sessiyasida `http://127.0.0.1:5002/prescriptions` ni oching.
2. S6a uchun bo‘sh yangi retsept formasi va bo‘sh TOTP maydonini oling.
3. Alohida sinov DB’da biriktirilgan demo patient va sun’iy dori/doza qiymatlari
   bilan formani yuboring; amaldagi TOTP kodini screenshotga kiritmang.
4. Bo‘sh formani `S06a_prescription_form.png`, yangi sun’iy yozuvni
   `S06b_prescription_created.png` sifatida oling.

### S7 — bemorlararo ruxsat rad etilishi — **MAVJUD**

1. Sinov DB’da demo patient A ga tegishli retsept yarating.
2. Boshqa demo patient B sifatida login qilib, A retseptining
   `http://127.0.0.1:5002/prescriptions/<id>` manzilini oching.
3. Ilovaning haqiqiy 404 javobini `S07_access_denied.png` sifatida oling.
   Saqlangan rasm umumiy 404 sahifasini ko‘rsatadi; unda retsept tafsiloti yo‘q.

### S8a/S8b — bir martalik dispense — **MAVJUD**

1. Demo pharmacist sifatida `http://127.0.0.1:5002/prescriptions` ni ikki
   tabda oching; ikkala tab ham bir xil sessiyada bo‘lsin.
2. Birinchi tabda faol demo retseptni bir marta bering; qaytgan “Berildi”
   holatini S8a sifatida oling.
3. Birinchi urinishdan keyingi muvaffaqiyat xabarini `S08a_dispense_success.png`
   sifatida, eski ikkinchi formani yuborgandagi haqiqiy 404 rad javobini
   `S08b_dispense_repeat_rejected.png` sifatida oling. DevTools, cookie yoki
   CSRF tokenini screenshotga olmang.

### S9 — audit jurnali — **MAVJUD**

1. Demo admin sessiyasiga qayting va
   `http://127.0.0.1:5002/admin/audit` ni oching.
2. S6/S8 demo amallariga mos `prescription_created`,
   `prescription_dispensed` va rad etilgan hodisalarni ko‘rsating.
3. Sahifa sarlavhasi va ustunlarini `S09_audit_log.png`, hodisa qatorlarini
   `S09_audit_events.png` sifatida oling. Saqlangan kadrlar demo ID va loopback
   IP `127.0.0.1` ni ko‘rsatadi.

### S10 — test natijasi — **MAVJUD**

1. PowerShell’da repository root papkasida quyidagi buyruqni bajaring:
   `.\.venv\Scripts\python.exe -m unittest discover -s tests -v`
2. Haqiqiy PowerShell terminalida bajarilgan natija: `Ran 48 tests in
   10.649s` va `OK`. Screenshot terminal oynasining o‘zidan olingan; uning
   ichidagi test matni o‘zgartirilmagan.
3. Fayl: `screenshots/S10_unittest_48_pass.png`. PNG sarlavhasi va tasvir
   dekodlanishi tekshirildi.

## Ishlatishdan oldingi talablar

- Mavjud yoki ishlab chiqarish DB’sini demo maqsadida o‘zgartirmang; alohida
  sinov bazasi va sun’iy foydalanuvchilar ishlating.
- `.env`, `SECRET_KEY`, Google secret, SMTP password, password, session cookie,
  reset token, CSRF token, TOTP QR/seed va backup kodni hech qachon kadrga
  kiritmang.
- Google OAuth va SMTP hozir sozlanmagan; ularning ishlashini screenshot bilan
  tasdiqlamang.
- Faqat amalda olingan screenshotlarni shu papkaga qo‘shing; qolgan joylarning
  bo‘sh turishi — to‘g‘ri va halol holat.
