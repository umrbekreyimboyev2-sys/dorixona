# O‘qituvchi uchun demo ssenariysi

**Mavzu:** Dorixona retsept tizimi, 12-variant  
**Maqsadli davomiylik:** 6–7 daqiqa  
**Demo manzili:** lokal server ishga tushirilgan haqiqiy manzil. Tekshiruvda
`http://127.0.0.1:5001` ishlatilgan; boshqa portda ishlatsangiz URL’ni moslang.

## Namoyishdan oldingi tayyorgarlik

1. Faqat o‘quv demo uchun alohida, test ma’lumotli DB ishlating. Mavjud yoki
   ishlab chiqarish DB’sini demo maqsadida o‘zgartirmang.
2. Lokal `.env` faylida `SECRET_KEY` bo‘lishini tekshiring; qiymatni terminal,
   ekran yozuvi yoki videoda ko‘rsatmang.
3. Admin hisobini oldindan tayyorlash zarur bo‘lsa, `.env` ichida
   `ADMIN_EMAIL` va `ADMIN_PASSWORD` ni faqat lokal tarzda belgilang. So‘ng
   `.\.venv\Scripts\python.exe -m flask --app wsgi:app init-db` ni demo DB’da
   bajaring. Maxfiy qiymatni buyruq satriga argument qilib bermang.
4. Demo uchun bemor, shifokor va farmatsevt hisoblarini tayyorlang. Shifokor
   hisobida TOTP sozlang; zaxira kodlarni kamera oldida ko‘rsatmang.
5. Serverni ishga tushirib, brauzerda bosh sahifa, login va ro‘yxatdan o‘tish
   sahifalarini oching. Rollar bo‘yicha alohida brauzer profillaridan foydalaning.
6. Google OAuth va SMTP ushbu tekshiruvda sozlanmagan. Ularni ishlayapti deb
   ko‘rsatmang; live sinovni credentiallar bilan keyin alohida o‘tkazish kerak.

## Vaqt bo‘yicha namoyish

| Vaqt | Qadam | Ko‘rsatiladigan natija |
|---|---|---|
| 0:00–0:35 | Loyiha maqsadi va arxitekturasi | Flask, SQLAlchemy, uch klinik rol va klinik huquq bermaydigan alohida Platform Admin. |
| 0:35–1:15 | Bemor sifatida ro‘yxatdan o‘tish | `/auth/register` formasini ko‘rsating. Xavfsiz demo emaildan foydalaning; parolni videoga yozmang. Yangi hisobga server `patient` rolini beradi. |
| 1:15–1:55 | Login va sessiya | Bemor hisobiga kiring. Dashboard ochilishini ko‘rsating; cookie qiymatini DevTools’da ochmang. Tizim Argon2id va server tomonidagi sessiya ishlatishini tushuntiring. |
| 1:55–2:35 | Administrator boshqaruvi | Admin panelida bemor va shifokor rollarini tayinlang, shifokorga bemorni biriktiring. O‘z admin vakolatini o‘zgartira olmasligini ayting. |
| 2:35–3:10 | Shifokor 2FA | Shifokor TOTP bilan tasdiqlaydi. TOTP’siz yoki biriktirilmagan bemorga retsept yaratish rad etilishini tushuntiring. |
| 3:10–4:00 | Retsept yaratish va bemor ko‘rishi | Shifokor biriktirilgan bemorga bitta retsept yozadi. Bemor faqat o‘z retseptini ko‘rishini ko‘rsating. Boshqa bemor ID’siga kirish 404 bilan rad etiladi. |
| 4:00–4:45 | Farmatsevt va bir martalik berish | Farmatsevt faol retseptni “berildi” deb belgilaydi. Ikkinchi urinish rad etiladi; DB unique constraint parallel takrorni ham to‘xtatadi. |
| 4:45–5:25 | Ruxsat rad etilishi va audit | Bemor admin sahifasiga kirganda 403 olishini; audit jurnalida rad etilgan hodisa qayd etilishini ko‘rsating. Parol, TOTP, token yoki sessiya ma’lumotini ko‘rsatmang. |
| 5:25–6:10 | Avtomatik tekshiruvlar | `.\.venv\Scripts\python.exe -m unittest discover -s tests -v` natijasini ko‘rsating: 2026-12-03 dagi bajarilishda 48 test o‘tdi. |
| 6:10–6:40 | Integratsiya va cheklovlar | Google OAuth/SMTP sozlanmagan va live sinov qilinmaganini; Word/video materiallari bilan kod tekshiruvini alohida ajrating. |

## Hisobot uchun screenshot joylari

S1–S10 uchun haqiqiy ekran tasvirlari `screenshots/` ichida bor va dalil
hisobotining alohida nusxasiga kiritilgan. Har birida test/demo ma’lumotidan foydalaning; parol, emailni
tiklash tokeni, TOTP/backup kod va boshqa maxfiy ma’lumotni hisobotga
qo‘shmang.

1. **S1 — Bosh sahifa:** loyiha sarlavhasi ko‘rinsin. Saqlangan capture’da
   address bar yo‘q; demoda `http://127.0.0.1:5001/` ni alohida brauzerda ko‘rsating.
2. **S2 — Ro‘yxatdan o‘tish:** forma bo‘sh yoki maxfiy ma’lumotlarsiz holatda.
3. **S3 — Login:** login sahifasi; hech qanday credential kiritilmagan.
4. **S4 — Admin rol/assignment:** faqat sun’iy demo hisoblari ko‘rinsin.
5. **S5 — Shifokor TOTP:** 2FA holati ko‘rinsin, QR/seed/kod esa berkitilsin.
6. **S6 — Retsept:** sun’iy patient va dori ma’lumotlari bilan yozilgan demo yozuvi.
7. **S7 — Ruxsat rad etilishi:** boshqa patient retseptiga kirishda 404 yoki 403.
8. **S8 — Dispense:** muvaffaqiyatli birinchi berish va takroriy urinish rad etilishi.
9. **S9 — Audit:** tegishli demo hodisalari; IP/emailni kerak bo‘lsa niqoblang.
10. **S10 — Test natijasi:** haqiqiy terminaldagi `Ran 48 tests in 10.649s` va `OK` chiqishi; screenshot `S10_unittest_48_pass.png` sifatida saqlandi.

S1–S10 rasmlari checklistda ko‘rsatilgan lokal, ajratilgan demo va PowerShell
terminalidan olingan. Terminal natijasi qayta chizilmagan.

## Savol-javob uchun qisqa izohlar

- **Nega bemor emaili/ID’si yetarli emas?** Obyekt ruxsati serverda `patient_id`
  va joriy doctor–patient biriktiruvi asosida tekshiriladi.
- **Retsept nega qayta berilmaydi?** Faol holatdagi shartli update va
  `PrescriptionDispense.prescription_id` unique constraint bir martalik
   invarianti ta’minlaydi.
- **Google login ishlaydimi?** OIDC/PKCE oqimi va lokal kriptografik testlar
  mavjud; haqiqiy Google client credentiallari yo‘q, shuning uchun live login
  tasdiqlanmagan.
- **Email tiklash ishlaydimi?** Token yaratish va xavfsizlik mantiqi testlangan;
  SMTP sozlanmaganligi sababli xat yuborilishi live tasdiqlanmagan.

## Yozuv va maxfiylik qoidalari

- Faqat sun’iy demo ma’lumotlaridan foydalaning; haqiqiy bemor ma’lumotini
  yozmang.
- `.env`, `SECRET_KEY`, Google secret, SMTP paroli, login paroli, reset URL/token,
  TOTP seed/QR va backup kodlarni yozib olmang.
- Hali yozib olinmagan videoni tayyor deb ko‘rsatmang. Bu fayl ssenariy, video
  emas.
