# ER diagramma

```mermaid
erDiagram
    ROLE ||--o{ USER_ROLE : assigned
    USER ||--o| USER_ROLE : has_domain_role
    USER ||--o| TWO_FACTOR : configures
    USER ||--o{ AUTH_SESSION : owns
    USER ||--o{ BACKUP_CODE : owns
    USER ||--o{ PASSWORD_RESET : requests
    USER ||--o{ DOCTOR_PATIENT_ASSIGNMENT : doctor
    USER ||--o{ DOCTOR_PATIENT_ASSIGNMENT : patient
    USER ||--o{ PRESCRIPTION : writes
    USER ||--o{ PRESCRIPTION : receives
    PRESCRIPTION ||--o| PRESCRIPTION_DISPENSE : dispensed_once
    USER ||--o{ PRESCRIPTION_DISPENSE : pharmacist
    USER ||--o{ AUDIT_LOG : subject
    USER ||--o{ AUDIT_LOG : actor

    USER {
        int id PK
        string name
        string email UK
        string password_hash
        string role "patient|doctor|pharmacist"
        bool is_platform_admin
        string google_sub UK
        bool email_verified
        bool is_active
        int failed_logins
        datetime locked_until
        datetime created_at
    }
    ROLE {
        int id PK
        string name UK
        string description
    }
    USER_ROLE {
        int id PK
        int user_id FK_UK
        int role_id FK
        int assigned_by FK
        datetime assigned_at
    }
    TWO_FACTOR {
        int id PK
        int user_id FK_UK
        string secret
        bool enabled
        datetime created_at
    }
    AUTH_SESSION {
        int id PK
        string token_hash UK
        int user_id FK
        datetime created_at
        datetime last_seen_at
        datetime expires_at
        datetime revoked_at
    }
    BACKUP_CODE {
        int id PK
        int user_id FK
        string code_hash
        datetime used_at
    }
    PASSWORD_RESET {
        int id PK
        int user_id FK
        string token_hash UK
        datetime created_at
        datetime expires_at
        datetime used_at
    }
    DOCTOR_PATIENT_ASSIGNMENT {
        int id PK
        int doctor_id FK
        int patient_id FK
        datetime created_at
    }
    PRESCRIPTION {
        int id PK
        int patient_id FK
        int doctor_id FK
        string medicine
        string dosage
        string instructions
        string status
        datetime created_at
        datetime dispensed_at
        int dispensed_by FK
    }
    PRESCRIPTION_DISPENSE {
        int id PK
        int prescription_id FK_UK
        int dispensed_by FK
        datetime dispensed_at
    }
    AUDIT_LOG {
        int id PK
        datetime occurred_at
        int user_id FK
        int actor_id FK
        string ip_address
        string event
        string result
        string details
    }
```

`User.role` legacy moslik maydoni bo‘lib, `Role` / `UserRole` bilan
sinxronlanadi. `DOCTOR_PATIENT_ASSIGNMENT(doctor_id, patient_id)` va
`PRESCRIPTION_DISPENSE(prescription_id)` juftliklari unique. `User.role` uchta klinik
qiymat bilan cheklangan; platform administrator `is_platform_admin` ustunida alohida.
Legacy `role=admin` yozuvlari `init-db` migratsiyasida o‘chirilmay, `patient` roli va
platform-admin bayrog‘iga o‘tkaziladi.

Hozirgi retsept modeli bitta dori/doza yozuvini saqlaydi; alohida
`PrescriptionItems` jadvali yo‘q. Har bir foydalanuvchiga bitta klinik rol berilishi
`UserRole.user_id` unique constraint bilan ta’minlanadi.
