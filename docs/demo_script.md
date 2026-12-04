# 5–7 daqiqalik demo ssenariysi

## Oldindan tayyorgarlik

- Lokal `.env` da `SECRET_KEY` va lokal `PUBLIC_ORIGIN` sozlangan bo‘lsin.
- Admin yaratish kerak bo‘lsa `ADMIN_EMAIL` / `ADMIN_PASSWORD` ni faqat `.env` ga
  kiriting; maxfiy qiymatni terminal yozuviga yoki videoga chiqarmang.
- `python -m flask --app wsgi:app init-db` bajaring.
- `python run.py` bilan serverni ishga tushiring.
- Google/SMTP sozlamalari yo‘q bo‘lsa, ularni live sinov sifatida ko‘rsatmang.

## Reja (taxminan 6 daqiqa)

| Vaqt | Ko‘rsatish |
|---|---|
| 0:00–0:40 | Loyiha maqsadi, 12-variant, uch klinik rol va alohida platform admin |
| 0:40–1:20 | Bemor ro‘yxatdan o‘tadi; rol serverda `patient` bo‘lib berilishini, `role=admin` mass assignment ishlamasligini ko‘rsatish |
| 1:20–2:10 | Admin panelida bemor va shifokor yaratish/rol tayinlash, shifokor-bemor biriktiruvi |
| 2:10–3:10 | Bemor ixtiyoriy TOTP sozlaydi; kod talab qilinib o‘chirish, keyin TOTP’siz login |
| 3:10–4:15 | Shifokor TOTP bilan login qiladi; biriktirilgan bemorga retsept yaratadi; noto‘g‘ri kod/unassigned patient rad etiladi |
| 4:15–5:10 | Bemor o‘z retseptini ko‘radi; boshqa bemor URL ID’si 404 bilan rad etiladi |
| 5:10–5:50 | Farmatsevt retseptni bir marta beradi; ikkinchi so‘rov 404, auditda denial |
| 5:50–6:20 | Admin clinical routes’dan 403 olishini; audit jurnalida hodisalarni ko‘rsatish |
| 6:20–6:40 | Test buyrug‘i va `docs/security_tests.md` natijalarini ko‘rsatish; live OAuth/SMTP cheklovini aytish |

Har bir rol uchun alohida brauzer profili yoki private session ishlating. Video va
screenshotlarda parollar, reset tokenlari, TOTP seed/QR va maxfiy sozlamalarni
ko‘rsatmang.
