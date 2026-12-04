# ABAC qoidalari

Quyidagi predikatlarda `active(u)` hisob faol va sessiya muddati tugamaganini,
`role(u, r)` foydalanuvchining klinik rolini, `assigned(d, p)` admin yaratgan
shifokor-bemor bog‘lanishini bildiradi.

## Formal qoidalar

```text
Permit(view_prescription, u, rx) :=
  active(u) AND NOT platform_admin(u) AND
  (
    (role(u, patient) AND rx.patient_id = u.id)
    OR
    (role(u, doctor) AND rx.doctor_id = u.id
      AND assigned(u.id, rx.patient_id))
    OR
    role(u, pharmacist)
  )

Permit(create_prescription, d, p) :=
  active(d) AND NOT platform_admin(d)
  AND role(d, doctor)
  AND assigned(d.id, p.id)
  AND d.totp_enabled
  AND verify_totp(d, request.totp_code)

Permit(dispense, f, rx) :=
  active(f) AND NOT platform_admin(f)
  AND role(f, pharmacist)
  AND rx.status = active
  AND NOT exists(PrescriptionDispense where prescription_id = rx.id)
```

`dispense` predikati DB tranzaksiyasida shartli `UPDATE` bilan bajariladi.
`PrescriptionDispense.prescription_id` unique constraint ikkinchi yozuvni DB
darajasida ham rad etadi. O‘zgarish va dispensing yozuvi bir commit’da saqlanadi;
takroriy urinish auditga yoziladi.

```text
Permit(manage_roles, a, target) :=
  active(a) AND platform_admin(a)
  AND a.id != target.id
  AND requested_role IN {patient, doctor, pharmacist}

Permit(manage_platform_admin, a, target) :=
  active(a) AND platform_admin(a)
  AND a.id != target.id
```

Platform admin uchun klinik endpointlarga deny-by-default qoidası qo‘llanadi.
Admin bayrog‘i domain `User.role` qiymatidan alohida `is_platform_admin`
ustunida saqlanadi.

## Majburiy invariantlar

1. Retsept bemorga va muallif shifokorga FK orqali bog‘langan.
2. Shifokor retsept yozishdan oldin bemor biriktiruvi mavjud bo‘lishi kerak.
3. Shifokor TOTP kodi yo‘q yoki noto‘g‘ri bo‘lsa retsept yozilmaydi.
4. `status` faqat `active` yoki `dispensed` qiymatini oladi.
5. Har bir retsept uchun ko‘pi bilan bitta `PrescriptionDispense` yozuvi mavjud.
6. Platform admin domain rolni `admin` qiymatiga o‘zgartira olmaydi; faqat uch klinik
   rol qabul qilinadi.
7. Muvaffaqiyatli va rad etilgan sezgir amal audit jurnaliga yoziladi.
