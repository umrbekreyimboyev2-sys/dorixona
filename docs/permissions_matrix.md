# Ruxsatlar matritsasi

## Rollarning chegarasi

Klinik rollar aynan uchta: `patient`, `doctor`, `pharmacist`. `User.is_platform_admin`
alohida platforma vakolatidir; u klinik rol hisoblanmaydi va retseptlarni ko‘rish yoki
berish huquqini bermaydi. Ro‘yxatdan o‘tish faqat `patient` rolini beradi.

| Resurs / amal | Bemor | Shifokor | Farmatsevt | Platform admin |
|---|---|---|---|---|
| O‘z retseptlarini ko‘rish | Ruxsat | Faqat o‘zi yozganlari | Barcha retseptlar | Rad |
| Boshqa bemor retseptini ko‘rish | Rad (404) | Faqat biriktirilgan bemor bilan bog‘liq va o‘zi yozgan retsept | Ruxsat | Rad |
| Retsept tafsiloti | Faqat egasi | Faqat muallif + amaldagi biriktiruv | Ruxsat | Rad |
| Retsept yaratish | Rad | Ruxsat: TOTP yoqilgan, joriy TOTP to‘g‘ri, bemor biriktirilgan | Rad | Rad |
| Retseptni “berildi” qilish | Rad | Rad | Ruxsat: faqat `active`, bir marta | Rad |
| O‘z ixtiyoriy TOTP’ini o‘chirish | Ruxsat: joriy kod bilan | Rad | Rad | Rad |
| Bemor/shifokor biriktirish | Rad | Rad | Rad | Ruxsat |
| Uch klinik rolni o‘zgartirish | Rad | Rad | Rad | Ruxsat, faqat boshqa foydalanuvchiga |
| Platform admin huquqini berish/olish | Rad | Rad | Rad | Ruxsat, faqat boshqa foydalanuvchiga |
| Admin paneli, sessiyalar, audit | Rad | Rad | Rad | Ruxsat |

## Serverdagi nazoratlar

- `require_roles("platform_admin")` platform vakolatini, `require_roles("pharmacist")`
  esa faqat klinik rolni tekshiradi. Platform admin klinik endpointlarda rad etiladi.
- Retsept ro‘yxati serverda foydalanuvchi ID va rol bo‘yicha filtrlanadi.
- Retsept tafsiloti uchun obyekt darajasidagi query ishlatiladi; ruxsatsiz obyekt
  404 qaytaradi.
- Noma’lum o‘zgartirish URL’i mavjud emas; Flask 404 bilan rad etadi.
- Barcha POST’lar CSRF token talab qiladi. Admin rollari va statuslari ham serverda
  tekshiriladi; foydalanuvchi yuborgan `role` maydoniga ishonilmaydi.

## Muhim marshrutlar

| Marshrut | Ruxsat |
|---|---|
| `GET /prescriptions` | Bemor, shifokor, farmatsevt |
| `POST /prescriptions` | Shifokor + biriktirilgan bemor + TOTP |
| `GET /prescriptions/<id>` | Egasi bo‘lgan bemor, muallif bo‘lgan shifokor (biriktiruvi bor), farmatsevt |
| `POST /prescriptions/<id>/dispense` | Farmatsevt |
| `POST /admin/doctor-patients` | Platform admin |
| `POST /admin/users/<id>/role` | Platform admin; faqat uch klinik rol |
| `POST /admin/users/<id>/platform-admin` | Platform admin; o‘ziga emas |
| `POST /auth/totp/disable` | Bemor |

Klinik rol `Role` katalogi va `UserRole` bog‘lanishida saqlanadi. `User.role`
mavjud yozuvlar bilan moslik uchun saqlangan mirror ustun bo‘lib, migration va
admin role update’larida shu tranzaksiyada sinxronlanadi. Uch rol DB constraint
hamda server-side allowlist bilan cheklangan.
