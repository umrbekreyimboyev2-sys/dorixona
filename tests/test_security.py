import os
import re
import sqlite3
import tempfile
from contextlib import closing
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path
from threading import Barrier
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pyotp
from joserfc import jwt
from joserfc.jwk import RSAKey
from sqlalchemy.exc import IntegrityError
from sqlalchemy import inspect, text

from app import (
    _migrate_legacy_platform_admins,
    _migrate_admin_bootstrap,
    _migrate_phone_auth,
    _migrate_prescription_cancellations,
    _normalize_database_url,
    create_app,
    oauth,
)
import app.security as security
from app.routes import _send_reset_email
from app.models import (
    AuthSession,
    AuditLog,
    BackupCode,
    DoctorPatientAssignment,
    PasswordReset,
    Prescription,
    PrescriptionDispense,
    User,
    db,
    utcnow,
)
from app.security import (
    assign_domain_role,
    hash_password,
    token_digest,
    verify_password,
    verify_totp,
)


class PharmacySecurityTests(unittest.TestCase):
    def setUp(self):
        self.app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "test-key-not-for-production",
                "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
                "COOKIE_SECURE": True,
                "PUBLIC_ORIGIN": "https://pharmacy.example.test",
                "TRUSTED_HOSTS": None,
                "GOOGLE_CLIENT_ID": "test-client-id",
                "GOOGLE_CLIENT_SECRET": "test-client-secret",
            }
        )
        self.client = self.app.test_client()
        self.client.environ_base["wsgi.url_scheme"] = "https"
        with self.app.app_context():
            db.create_all()
            self.patient = self._user("patient@example.test", "patient")
            self.other_patient = self._user("other@example.test", "patient")
            self.doctor = self._user("doctor@example.test", "doctor")
            self.doctor.totp_secret = pyotp.random_base32()
            self.doctor.totp_enabled = True
            self.pharmacist = self._user("pharmacist@example.test", "pharmacist")
            self.admin = self._user("admin@example.test", "patient")
            self.admin.is_platform_admin = True
            self.pharmacist_id = self.pharmacist.id
            self.prescription = Prescription(
                patient_id=self.patient.id,
                doctor_id=self.doctor.id,
                medicine="Dori A",
                dosage="1 tablet",
            )
            db.session.add_all(
                [
                    self.prescription,
                    DoctorPatientAssignment(
                        doctor_id=self.doctor.id,
                        patient_id=self.patient.id,
                    ),
                ]
            )
            db.session.commit()
            self.patient_id = self.patient.id
            self.other_patient_id = self.other_patient.id
            self.doctor_id = self.doctor.id
            self.admin_id = self.admin.id
            self.prescription_id = self.prescription.id
            self.doctor_secret = self.doctor.totp_secret

    def tearDown(self):
        with self.app.app_context():
            db.session.remove()
            db.engine.dispose()

    @staticmethod
    def _user(email, role):
        user = User(
            name=email.split("@")[0],
            email=email,
            password_hash=hash_password("GoodPassword!42"),
            role=role,
            email_verified=True,
        )
        db.session.add(user)
        db.session.flush()
        assign_domain_role(user, role)
        return user

    def _csrf(self):
        response = self.client.get("/auth/login")
        match = re.search(rb'name="csrf_token" value="([^"]+)"', response.data)
        self.assertIsNotNone(match)
        return match.group(1).decode()

    def _login(
        self, identifier, password="GoodPassword!42", totp_code="", role=None
    ):
        if role is None:
            with self.app.app_context():
                user = User.query.filter_by(email=identifier).first()
                if user is None:
                    user = User.query.filter_by(phone_number=identifier).first()
                role = user.role if user else "patient"
        return self.client.post(
            "/auth/login",
            data={
                "csrf_token": self._csrf(),
                "identifier": identifier,
                "role": role,
                "password": password,
                "totp_code": totp_code,
            },
            follow_redirects=False,
        )

    def _login_as(self, email):
        with self.app.app_context():
            user = User.query.filter_by(email=email).first()
            if user.is_platform_admin:
                user.totp_secret = pyotp.random_base32()
                user.totp_enabled = True
                totp_code = pyotp.TOTP(user.totp_secret).now()
            else:
                user.totp_enabled = False
                totp_code = ""
            db.session.commit()
        response = self._login(email, totp_code=totp_code)
        self.assertEqual(response.status_code, 302)

    @staticmethod
    def _signed_google_token(key, **overrides):
        now = int(time.time())
        claims = {
            "iss": "https://accounts.google.com",
            "aud": "test-client-id",
            "sub": "google-subject-1",
            "email": "patient@example.test",
            "email_verified": True,
            "name": "Verified Patient",
            "nonce": "nonce-value",
            "iat": now,
            "exp": now + 300,
        }
        claims.update(overrides)
        return jwt.encode(
            {"alg": "RS256", "kid": "google-test-key"},
            claims,
            key,
        )

    def _authlib_oidc_client(self):
        with self.app.app_context():
            client = oauth.create_client("google")
        metadata = {
            "issuer": "https://accounts.google.com",
            "id_token_signing_alg_values_supported": ["RS256"],
        }
        return client, metadata

    def _verified_google_token_response(self, oidc_client, signed_token):
        def authorize_access_token(**kwargs):
            self.assertEqual(kwargs.get("code_verifier"), "code-verifier")
            return {
                "userinfo": oidc_client.parse_id_token(
                    {"id_token": signed_token},
                    nonce="nonce-value",
                    leeway=0,
                )
            }

        return authorize_access_token

    def test_init_db_bootstraps_hashed_admin_without_removing_existing_users(self):
        app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "test-key-not-for-production",
                "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
                "ADMIN_EMAIL": "bootstrap-admin@example.test",
                "ADMIN_PASSWORD": "BootstrapSecure!2026",
            }
        )
        with app.app_context():
            db.create_all()
            db.session.add(
                User(
                    name="Existing patient",
                    email="existing-patient@example.test",
                    password_hash=hash_password("ExistingSecure!2026"),
                    role="patient",
                )
            )
            db.session.commit()

        runner = app.test_cli_runner()
        result = runner.invoke(args=["init-db"])
        self.assertEqual(result.exit_code, 0, result.output)
        with app.app_context():
            users = User.query.order_by(User.email).all()
            self.assertEqual(len(users), 2)
            admin = User.query.filter_by(email="bootstrap-admin@example.test").one()
            self.assertEqual(admin.role, "patient")
            self.assertTrue(admin.is_platform_admin)
            self.assertTrue(admin.must_change_password)
            self.assertTrue(admin.password_hash.startswith("$argon2id$"))
            self.assertTrue(verify_password(admin.password_hash, "BootstrapSecure!2026"))
            self.assertIsNotNone(User.query.filter_by(email="existing-patient@example.test").first())

        result = runner.invoke(args=["init-db"])
        self.assertEqual(result.exit_code, 0, result.output)
        with app.app_context():
            self.assertEqual(User.query.filter_by(email="bootstrap-admin@example.test").count(), 1)

    def test_phone_only_admin_bootstrap_forces_password_change_and_totp(self):
        app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "test-key-not-for-production",
                "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
            }
        )
        with app.app_context():
            db.create_all()
            patient = User(
                name="Existing patient",
                phone_number="+998901112233",
                password_hash=hash_password("ExistingSecure!2026"),
                role="patient",
            )
            db.session.add(patient)
            db.session.flush()
            assign_domain_role(patient, "patient")
            prescription = Prescription(
                patient_id=patient.id,
                doctor_id=patient.id,
                medicine="Synthetic medicine",
                dosage="1 tablet",
            )
            db.session.add(prescription)
            db.session.commit()

        result = app.test_cli_runner().invoke(
            args=["bootstrap-admin", "--phone", "+998 33 333 44 55"]
        )
        self.assertEqual(result.exit_code, 0, result.output)
        password_match = re.search(
            r"Temporary password \(shown once\): ([^\r\n]+)", result.output
        )
        self.assertIsNotNone(password_match)
        temporary_password = password_match.group(1)

        with app.app_context():
            admin = User.query.filter_by(phone_number="+998333334455").one()
            admin_id = admin.id
            self.assertIsNone(admin.email)
            self.assertEqual(admin.role, "patient")
            self.assertTrue(admin.is_platform_admin)
            self.assertTrue(admin.must_change_password)
            self.assertTrue(admin.password_hash.startswith("$argon2id$"))
            self.assertTrue(verify_password(admin.password_hash, temporary_password))
            self.assertEqual(User.query.count(), 2)
            self.assertEqual(Prescription.query.count(), 1)

        client = app.test_client()
        client.environ_base["wsgi.url_scheme"] = "https"
        login_page = client.get("/auth/login")
        csrf = re.search(
            rb'name="csrf_token" value="([^"]+)"', login_page.data
        ).group(1).decode()
        login = client.post(
            "/auth/login",
            data={
                "csrf_token": csrf,
                "identifier": "+998 33 333 44 55",
                "role": "patient",
                "password": temporary_password,
                "totp_code": "",
            },
        )
        self.assertEqual(login.status_code, 302)
        self.assertEqual(login.headers["Location"], "/auth/change-password")
        self.assertEqual(
            client.get("/admin/users").headers["Location"],
            "/auth/change-password",
        )

        change_page = client.get("/auth/change-password")
        csrf = re.search(
            rb'name="csrf_token" value="([^"]+)"', change_page.data
        ).group(1).decode()
        changed_password = "NewAdminPassword!2026"
        changed = client.post(
            "/auth/change-password",
            data={
                "csrf_token": csrf,
                "current_password": temporary_password,
                "new_password": changed_password,
                "confirm_password": changed_password,
            },
        )
        self.assertEqual(changed.status_code, 302)
        self.assertEqual(changed.headers["Location"], "/auth/totp/setup")

        setup_page = client.get("/auth/totp/setup")
        secret = re.search(rb"<code>([A-Z2-7]+)</code>", setup_page.data).group(1).decode()
        csrf = re.search(
            rb'name="csrf_token" value="([^"]+)"', setup_page.data
        ).group(1).decode()
        setup = client.post(
            "/auth/totp/setup",
            data={
                "csrf_token": csrf,
                "totp_code": pyotp.TOTP(secret).now(),
            },
        )
        self.assertEqual(setup.status_code, 302)
        codes_page = client.get("/auth/totp/setup")
        backup_code = re.search(
            rb"<li><code>([A-F0-9]+)</code></li>", codes_page.data
        ).group(1).decode()
        self.assertEqual(codes_page.data.count(b"<li><code>"), 10)
        self.assertEqual(client.get("/admin/users").status_code, 200)

        csrf = re.search(
            rb'name="csrf_token" value="([^"]+)"', codes_page.data
        ).group(1).decode()
        client.post("/auth/logout", data={"csrf_token": csrf})
        login_page = client.get("/auth/login")
        csrf = re.search(
            rb'name="csrf_token" value="([^"]+)"', login_page.data
        ).group(1).decode()
        backup_login = client.post(
            "/auth/login",
            data={
                "csrf_token": csrf,
                "identifier": "+998333334455",
                "role": "patient",
                "password": changed_password,
                "totp_code": backup_code,
            },
        )
        self.assertEqual(backup_login.status_code, 302)
        self.assertEqual(client.get("/admin/users").status_code, 200)
        with app.app_context():
            admin = db.session.get(User, admin_id)
            self.assertFalse(admin.must_change_password)
            self.assertTrue(admin.totp_enabled)
            self.assertEqual(
                BackupCode.query.filter_by(user_id=admin_id, used_at=None).count(),
                9,
            )
            self.assertEqual(Prescription.query.count(), 1)

    def test_recover_admin_rotates_password_without_recreating_account(self):
        app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "test-key-not-for-production",
                "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
            }
        )
        with app.app_context():
            db.create_all()
            admin = User(
                name="Existing administrator",
                phone_number="+998901234567",
                password_hash=hash_password("OldAdminPassword!2026"),
                role="patient",
                is_platform_admin=True,
                must_change_password=False,
            )
            admin.totp_secret = pyotp.random_base32()
            admin.totp_enabled = True
            db.session.add(admin)
            db.session.flush()
            assign_domain_role(admin, "patient")
            admin_id = admin.id
            db.session.add(
                AuthSession(
                    token_hash=token_digest("old-admin-session"),
                    user_id=admin.id,
                    expires_at=utcnow() + timedelta(hours=1),
                )
            )
            db.session.add(
                BackupCode(user_id=admin.id, code_hash=hash_password("OLD1234567"))
            )
            db.session.commit()

        result = app.test_cli_runner().invoke(
            args=[
                "recover-admin",
                "--phone",
                "+998 90 123 45 67",
                "--confirm",
            ]
        )
        self.assertEqual(result.exit_code, 0, result.output)
        preserved_password_match = re.search(
            r"Temporary password \(shown once\): ([^\r\n]+)", result.output
        )
        self.assertIsNotNone(preserved_password_match)
        with app.app_context():
            admin = db.session.get(User, admin_id)
            self.assertTrue(admin.totp_enabled)
            self.assertEqual(BackupCode.query.filter_by(user_id=admin_id).count(), 1)

        result = app.test_cli_runner().invoke(
            args=[
                "recover-admin",
                "--phone",
                "+998 90 123 45 67",
                "--confirm",
                "--reset-totp",
            ]
        )
        self.assertEqual(result.exit_code, 0, result.output)
        password_match = re.search(
            r"Temporary password \(shown once\): ([^\r\n]+)", result.output
        )
        self.assertIsNotNone(password_match)
        temporary_password = password_match.group(1)
        with app.app_context():
            admin = db.session.get(User, admin_id)
            self.assertTrue(verify_password(admin.password_hash, temporary_password))
            self.assertTrue(admin.must_change_password)
            self.assertFalse(admin.totp_enabled)
            self.assertIsNone(admin.totp_secret)
            self.assertEqual(BackupCode.query.filter_by(user_id=admin_id).count(), 0)
            self.assertEqual(User.query.filter_by(is_platform_admin=True).count(), 1)
            self.assertIsNotNone(
                AuthSession.query.filter_by(user_id=admin_id).one().revoked_at
            )

    def test_admin_registration_role_cannot_be_self_selected(self):
        response = self.client.post(
            "/auth/register",
            data={
                "csrf_token": self._csrf(),
                "name": "Synthetic Admin",
                "phone_number": "+998 90 987 65 43",
                "password": "SyntheticSecure!2026",
                "role": "admin",
            },
        )
        self.assertEqual(response.status_code, 200)
        with self.app.app_context():
            self.assertIsNone(
                User.query.filter_by(phone_number="+998909876543").first()
            )

    def test_init_db_rejects_a_weak_admin_password(self):
        app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "test-key-not-for-production",
                "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
                "ADMIN_EMAIL": "weak-admin@example.test",
                "ADMIN_PASSWORD": "password123",
            }
        )
        result = app.test_cli_runner().invoke(args=["init-db"])
        self.assertNotEqual(result.exit_code, 0)
        with app.app_context():
            self.assertEqual(User.query.count(), 0)

    def test_admin_bootstrap_migration_preserves_existing_user_rows(self):
        app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "test-key-not-for-production",
                "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
            }
        )
        with app.app_context():
            db.session.execute(
                text(
                    "CREATE TABLE user (id INTEGER PRIMARY KEY, "
                    "name VARCHAR(120) NOT NULL, role VARCHAR(20) NOT NULL)"
                )
            )
            db.session.execute(
                text("INSERT INTO user (id, name, role) VALUES (9, 'Existing', 'patient')")
            )
            db.session.commit()

            _migrate_admin_bootstrap()

            row = db.session.execute(
                text("SELECT id, name, role, must_change_password FROM user")
            ).one()
            self.assertEqual((row.id, row.name, row.role), (9, "Existing", "patient"))
            self.assertFalse(row.must_change_password)

    def test_admin_bootstrap_refuses_to_promote_or_duplicate(self):
        with self.app.app_context():
            patient = db.session.get(User, self.patient_id)
            patient.phone_number = "+998901234567"
            db.session.commit()
        result = self.app.test_cli_runner().invoke(
            args=["bootstrap-admin", "--phone", "+998 90 123 45 67"]
        )
        self.assertNotEqual(result.exit_code, 0)
        with self.app.app_context():
            patient = db.session.get(User, self.patient_id)
            self.assertEqual(patient.role, "patient")
            self.assertFalse(patient.is_platform_admin)
            self.assertEqual(User.query.filter_by(is_platform_admin=True).count(), 1)

    def test_admin_bootstrap_backup_preserves_existing_users_and_prescriptions(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            database_path = Path(temporary_directory, "pharmacy.db")
            app = create_app(
                {
                    "TESTING": True,
                    "SECRET_KEY": "test-key-not-for-production",
                    "SQLALCHEMY_DATABASE_URI": f"sqlite:///{database_path.as_posix()}",
                }
            )
            app.instance_path = temporary_directory
            with app.app_context():
                db.create_all()
                patient = User(
                    name="Existing patient",
                    phone_number="+998901112233",
                    password_hash=hash_password("ExistingPatient!2026"),
                    role="patient",
                )
                doctor = User(
                    name="Existing doctor",
                    phone_number="+998901112244",
                    password_hash=hash_password("ExistingDoctor!2026"),
                    role="doctor",
                )
                db.session.add_all([patient, doctor])
                db.session.flush()
                assign_domain_role(patient, "patient")
                assign_domain_role(doctor, "doctor")
                db.session.add(
                    Prescription(
                        patient_id=patient.id,
                        doctor_id=doctor.id,
                        medicine="Synthetic medicine",
                        dosage="1 tablet",
                    )
                )
                db.session.commit()
                db.session.execute(
                    text("ALTER TABLE user DROP COLUMN must_change_password")
                )
                db.session.commit()

            migration = app.test_cli_runner().invoke(
                args=["migrate-admin-security"]
            )
            self.assertEqual(migration.exit_code, 0, migration.output)
            migration_backup = re.search(
                r"Database backup: ([^\r\n]+)", migration.output
            )
            self.assertIsNotNone(migration_backup)
            self.assertTrue(Path(migration_backup.group(1)).is_file())

            result = app.test_cli_runner().invoke(
                args=["bootstrap-admin", "--phone", "+998 33 333 44 55"]
            )
            self.assertEqual(result.exit_code, 0, result.output)
            backup_match = re.search(r"Database backup: ([^\r\n]+)", result.output)
            self.assertIsNotNone(backup_match)
            backup_path = Path(backup_match.group(1))
            self.assertTrue(backup_path.is_file())
            with closing(sqlite3.connect(str(backup_path))) as backup:
                self.assertEqual(
                    backup.execute("SELECT COUNT(*) FROM user").fetchone()[0], 2
                )
                self.assertEqual(
                    backup.execute("SELECT COUNT(*) FROM prescription").fetchone()[0],
                    1,
                )
            with app.app_context():
                self.assertEqual(User.query.count(), 3)
                self.assertEqual(Prescription.query.count(), 1)
                self.assertEqual(
                    User.query.filter_by(phone_number="+998901112233").one().role,
                    "patient",
                )
                self.assertEqual(
                    User.query.filter_by(phone_number="+998901112244").one().role,
                    "doctor",
                )
                db.session.remove()
                db.engine.dispose()

    def test_prescription_cancellation_migration_preserves_existing_rows(self):
        app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "test-key-not-for-production",
                "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
            }
        )
        with app.app_context():
            db.session.execute(
                text(
                    "CREATE TABLE prescription (id INTEGER PRIMARY KEY, "
                    "status VARCHAR(20) NOT NULL)"
                )
            )
            db.session.execute(
                text("INSERT INTO prescription (id, status) VALUES (7, 'active')")
            )
            db.session.commit()

            _migrate_prescription_cancellations()
            _migrate_prescription_cancellations()

            columns = {
                column["name"]
                for column in inspect(db.engine).get_columns("prescription")
            }
            row = db.session.execute(
                text(
                    "SELECT id, status, cancelled_at, cancellation_reason "
                    "FROM prescription WHERE id = 7"
                )
            ).one()
            self.assertTrue({"cancelled_at", "cancellation_reason"}.issubset(columns))
            self.assertEqual(row.id, 7)
            self.assertEqual(row.status, "active")
            self.assertIsNone(row.cancelled_at)
            self.assertEqual(row.cancellation_reason, "")

    def test_legacy_admin_role_is_migrated_without_deleting_the_user(self):
        app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "test-key-not-for-production",
                "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
            }
        )
        with app.app_context():
            db.session.execute(
                text(
                    "CREATE TABLE user (id INTEGER PRIMARY KEY, role VARCHAR(20) NOT NULL, "
                    "totp_secret VARCHAR(64), totp_enabled BOOLEAN NOT NULL DEFAULT FALSE)"
                )
            )
            legacy_totp_secret = pyotp.random_base32()
            db.session.execute(
                text(
                    "INSERT INTO user (id, role, totp_secret, totp_enabled) "
                    "VALUES (1, 'admin', :secret, TRUE)"
                ),
                {"secret": legacy_totp_secret},
            )
            db.session.commit()
            db.create_all()
            _migrate_legacy_platform_admins()
            row = db.session.execute(
                text("SELECT id, role, is_platform_admin FROM user WHERE id = 1")
            ).one()
            self.assertEqual(row.id, 1)
            self.assertEqual(row.role, "patient")
            self.assertTrue(row.is_platform_admin)
            assigned_role = db.session.execute(
                text(
                    "SELECT role.name FROM user_roles "
                    "JOIN role ON role.id = user_roles.role_id WHERE user_roles.user_id = 1"
                )
            ).scalar_one()
            self.assertEqual(assigned_role, "patient")
            migrated_factor = db.session.execute(
                text("SELECT secret, enabled FROM two_factor WHERE user_id = 1")
            ).one()
            self.assertEqual(migrated_factor.secret, legacy_totp_secret)
            self.assertTrue(migrated_factor.enabled)
            db.session.remove()
            db.engine.dispose()

    def test_phone_auth_migration_preserves_users_indexes_and_foreign_keys(self):
        app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "test-key-not-for-production",
                "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
            }
        )
        with app.app_context():
            connection = db.engine.raw_connection()
            cursor = connection.cursor()
            cursor.execute(
                "CREATE TABLE user ("
                "id INTEGER NOT NULL, "
                "name VARCHAR(120) NOT NULL, "
                "email VARCHAR(254) NOT NULL, "
                "password_hash VARCHAR(255), "
                "role VARCHAR(20) NOT NULL, "
                "google_sub VARCHAR(255), "
                "email_verified BOOLEAN NOT NULL, "
                "is_active BOOLEAN NOT NULL, "
                "totp_secret VARCHAR(64), "
                "totp_enabled BOOLEAN NOT NULL, "
                "failed_logins INTEGER NOT NULL, "
                "locked_until DATETIME, "
                "created_at DATETIME NOT NULL, "
                "is_platform_admin BOOLEAN NOT NULL DEFAULT FALSE, "
                "PRIMARY KEY (id), UNIQUE (google_sub))"
            )
            cursor.execute(
                "CREATE TABLE two_factor ("
                "id INTEGER PRIMARY KEY, "
                "user_id INTEGER NOT NULL UNIQUE REFERENCES user(id), "
                "secret VARCHAR(64), "
                "enabled BOOLEAN NOT NULL, "
                "created_at DATETIME NOT NULL)"
            )
            cursor.execute(
                "CREATE UNIQUE INDEX ix_user_email ON user (email)"
            )
            cursor.execute(
                "CREATE TABLE auth_session ("
                "id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL "
                "REFERENCES user(id))"
            )
            cursor.execute(
                "INSERT INTO user "
                "(id, name, email, role, email_verified, is_active, "
                "totp_secret, totp_enabled, failed_logins, created_at) "
                "VALUES (7, 'Synthetic Legacy User', 'legacy@example.test', "
                "'patient', 1, 1, 'JBSWY3DPEHPK3PXP', 1, 0, '2026-01-01 00:00:00')"
            )
            cursor.execute("INSERT INTO auth_session (id, user_id) VALUES (9, 7)")
            connection.commit()
            cursor.close()
            connection.close()

            self.assertTrue(_migrate_phone_auth())
            columns = {
                column["name"]: column
                for column in inspect(db.engine).get_columns("user")
            }
            self.assertTrue(columns["email"]["nullable"])
            self.assertIn("phone_number", columns)
            self.assertIn("recovery_email", columns)
            self.assertIn("requested_role", columns)
            with db.engine.connect() as migrated_connection:
                user_row = migrated_connection.exec_driver_sql(
                    "SELECT id, name, email, role FROM user WHERE id = 7"
                ).one()
                session_row = migrated_connection.exec_driver_sql(
                    "SELECT id, user_id FROM auth_session WHERE id = 9"
                ).one()
                indexes = migrated_connection.exec_driver_sql(
                    "PRAGMA index_list(user)"
                ).all()
                foreign_key_errors = migrated_connection.exec_driver_sql(
                    "PRAGMA foreign_key_check"
                ).all()
            self.assertEqual(
                tuple(user_row),
                (7, "Synthetic Legacy User", "legacy@example.test", "patient"),
            )
            self.assertEqual(tuple(session_row), (9, 7))
            self.assertTrue(
                any(row[1] == "ix_user_email" and row[2] for row in indexes)
            )
            self.assertTrue(
                any(row[1] == "ix_user_phone_number" and row[2] for row in indexes)
            )
            self.assertEqual(foreign_key_errors, [])
            factor = db.session.execute(
                text("SELECT secret, enabled FROM two_factor WHERE user_id = 7")
            ).one()
            self.assertEqual(factor.secret, "JBSWY3DPEHPK3PXP")
            self.assertTrue(factor.enabled)

            new_user = User(name="Synthetic Registration", role="patient")
            db.session.add(new_user)
            db.session.flush()
            legacy_totp_default = db.session.execute(
                text("SELECT totp_enabled FROM user WHERE id = :user_id"),
                {"user_id": new_user.id},
            ).scalar_one()
            self.assertFalse(legacy_totp_default)
            db.session.commit()
            self.assertFalse(_migrate_phone_auth())
            db.session.remove()
            db.engine.dispose()

    def test_password_registration_stores_argon2id_and_rejects_mass_assignment(self):
        csrf = self._csrf()
        response = self.client.post(
            "/auth/register",
            data={
                "csrf_token": csrf,
                "name": "New Patient",
                "phone_number": "+998 90 123 45 67",
                "recovery_email": "new@example.test",
                "password": "AnotherGood!987",
                "role": "patient",
                "is_platform_admin": "true",
            },
        )
        self.assertEqual(response.status_code, 302)
        with self.app.app_context():
            user = User.query.filter_by(phone_number="+998901234567").one()
            self.assertTrue(user.password_hash.startswith("$argon2id$"))
            self.assertEqual(user.role, "patient")
            self.assertFalse(user.is_platform_admin)
            self.assertEqual(user.user_roles.role.name, "patient")
            self.assertEqual(user.recovery_email, "new@example.test")

    def test_phone_login_normalizes_number_and_legacy_email_login_remains_available(self):
        with self.app.app_context():
            patient = db.session.get(User, self.patient_id)
            patient.phone_number = "+998901234567"
            db.session.commit()

        phone_login = self._login("+998 90 123 45 67")
        self.assertEqual(phone_login.status_code, 302)
        self.assertEqual(phone_login.headers["Location"], "/dashboard")
        self.client.post(
            "/auth/logout",
            data={"csrf_token": self._csrf()},
        )
        legacy_login = self._login("patient@example.test")
        self.assertEqual(legacy_login.status_code, 302)
        self.assertEqual(legacy_login.headers["Location"], "/dashboard")

    def test_login_rejects_a_role_that_does_not_match_the_account(self):
        response = self._login("patient@example.test", role="doctor")
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(self.client.get_cookie("pharmacy_session"))
        with self.app.app_context():
            self.assertEqual(
                AuditLog.query.filter_by(
                    event="login_role_mismatch", result="denied"
                ).count(),
                1,
            )

    def test_registration_rejects_invalid_and_duplicate_phone_numbers(self):
        csrf = self._csrf()
        invalid = self.client.post(
            "/auth/register",
            data={
                "csrf_token": csrf,
                "name": "Invalid Phone",
                "phone_number": "901234567",
                "password": "SyntheticSecure!2026",
            },
        )
        self.assertEqual(invalid.status_code, 200)

        valid = self.client.post(
            "/auth/register",
            data={
                "csrf_token": csrf,
                "name": "First Phone",
                "phone_number": "+998 90 234 56 78",
                "password": "SyntheticSecure!2026",
            },
        )
        self.assertEqual(valid.status_code, 302)
        duplicate = self.client.post(
            "/auth/register",
            data={
                "csrf_token": csrf,
                "name": "Duplicate Phone",
                "phone_number": "+998902345678",
                "password": "SyntheticSecure!2026",
            },
        )
        self.assertEqual(duplicate.status_code, 200)
        with self.app.app_context():
            self.assertEqual(
                User.query.filter_by(phone_number="+998902345678").count(), 1
            )

    def test_doctor_signup_waits_for_admin_approval_before_role_login(self):
        csrf = self._csrf()
        response = self.client.post(
            "/auth/register",
            data={
                "csrf_token": csrf,
                "name": "Synthetic Doctor Request",
                "phone_number": "+998 90 333 44 55",
                "password": "SyntheticSecure!2026",
                "role": "doctor",
            },
        )
        self.assertEqual(response.status_code, 302)
        with self.app.app_context():
            requested_user = User.query.filter_by(
                phone_number="+998903334455"
            ).one()
            requested_user_id = requested_user.id
            self.assertFalse(requested_user.is_active)
            self.assertEqual(requested_user.role, "patient")
            self.assertEqual(requested_user.requested_role, "doctor")

        denied = self._login(
            "+998903334455",
            password="SyntheticSecure!2026",
            role="doctor",
        )
        self.assertEqual(denied.status_code, 200)

        admin_secret = pyotp.random_base32()
        with self.app.app_context():
            admin = db.session.get(User, self.admin_id)
            admin.totp_secret = admin_secret
            admin.totp_enabled = True
            db.session.commit()
        admin_login = self._login(
            "admin@example.test",
            totp_code=pyotp.TOTP(admin_secret).now(),
            role="patient",
        )
        self.assertEqual(admin_login.status_code, 302)
        approved = self.client.post(
            f"/admin/users/{requested_user_id}/approve-role",
            data={"csrf_token": self._csrf()},
        )
        self.assertEqual(approved.status_code, 302)
        with self.app.app_context():
            requested_user = db.session.get(User, requested_user_id)
            self.assertTrue(requested_user.is_active)
            self.assertEqual(requested_user.role, "doctor")
            self.assertIsNone(requested_user.requested_role)
            self.assertEqual(requested_user.user_roles.role.name, "doctor")

        allowed = self._login(
            "+998903334455",
            password="SyntheticSecure!2026",
            role="doctor",
        )
        self.assertEqual(allowed.status_code, 302)
        prescription_page = self.client.get("/prescriptions")
        self.assertEqual(prescription_page.status_code, 200)
        self.assertIn(b"Yangi retsept", prescription_page.data)

    def test_pharmacist_signup_is_inactive_until_admin_approval(self):
        response = self.client.post(
            "/auth/register",
            data={
                "csrf_token": self._csrf(),
                "name": "Synthetic Pharmacist Request",
                "phone_number": "+998 90 333 44 66",
                "password": "SyntheticSecure!2026",
                "role": "pharmacist",
            },
        )
        self.assertEqual(response.status_code, 302)
        with self.app.app_context():
            requested_user = User.query.filter_by(
                phone_number="+998903334466"
            ).one()
            self.assertFalse(requested_user.is_active)
            self.assertEqual(requested_user.role, "patient")
            self.assertEqual(requested_user.requested_role, "pharmacist")

    def test_pharmacist_role_approval_allows_phone_login_and_prescription_page(self):
        response = self.client.post(
            "/auth/register",
            data={
                "csrf_token": self._csrf(),
                "name": "Synthetic Approved Pharmacist",
                "phone_number": "+998 90 333 44 67",
                "password": "SyntheticSecure!2026",
                "role": "pharmacist",
            },
        )
        self.assertEqual(response.status_code, 302)
        with self.app.app_context():
            pharmacist = User.query.filter_by(
                phone_number="+998903334467"
            ).one()
            pharmacist_id = pharmacist.id
            self.assertFalse(pharmacist.is_active)
            self.assertEqual(pharmacist.requested_role, "pharmacist")

        denied = self._login(
            "+998903334467",
            password="SyntheticSecure!2026",
            role="pharmacist",
        )
        self.assertEqual(denied.status_code, 200)

        admin_secret = pyotp.random_base32()
        with self.app.app_context():
            admin = db.session.get(User, self.admin_id)
            admin.totp_secret = admin_secret
            admin.totp_enabled = True
            db.session.commit()
        admin_login = self._login(
            "admin@example.test",
            totp_code=pyotp.TOTP(admin_secret).now(),
            role="patient",
        )
        self.assertEqual(admin_login.status_code, 302)
        approved = self.client.post(
            f"/admin/users/{pharmacist_id}/approve-role",
            data={"csrf_token": self._csrf()},
        )
        self.assertEqual(approved.status_code, 302)
        with self.app.app_context():
            pharmacist = db.session.get(User, pharmacist_id)
            self.assertTrue(pharmacist.is_active)
            self.assertEqual(pharmacist.role, "pharmacist")
            self.assertIsNone(pharmacist.requested_role)
            self.assertEqual(pharmacist.user_roles.role.name, "pharmacist")

        allowed = self._login(
            "+998903334467",
            password="SyntheticSecure!2026",
            role="pharmacist",
        )
        self.assertEqual(allowed.status_code, 302)
        prescription_page = self.client.get("/prescriptions")
        self.assertEqual(prescription_page.status_code, 200)
        self.assertNotIn(b"Yangi retsept", prescription_page.data)

    def test_phone_linking_existing_user_requires_recent_totp(self):
        secret = pyotp.random_base32()
        with self.app.app_context():
            admin = db.session.get(User, self.admin_id)
            admin.totp_secret = secret
            admin.totp_enabled = True
            db.session.commit()

        self._login(
            "admin@example.test",
            totp_code=pyotp.TOTP(secret).now(),
            role="patient",
        )
        response = self.client.post(
            f"/admin/users/{self.patient_id}/phone",
            data={
                "csrf_token": self._csrf(),
                "phone_number": "+998 90 444 55 66",
            },
        )
        self.assertEqual(response.status_code, 302)
        with self.app.app_context():
            patient = db.session.get(User, self.patient_id)
            self.assertEqual(patient.phone_number, "+998904445566")
            self.assertEqual(
                AuditLog.query.filter_by(
                    event="phone_linked", result="success"
                ).count(),
                1,
            )

    def test_five_failed_logins_temporarily_lock_account(self):
        for _ in range(10):
            self._login("patient@example.test", password="incorrect-password")
        with self.app.app_context():
            user = User.query.filter_by(email="patient@example.test").one()
            self.assertEqual(user.failed_logins, 5)
            self.assertGreater(user.locked_until, utcnow().replace(tzinfo=None))
        response = self._login("patient@example.test")
        self.assertIn(b"Kirish amalga oshmadi", response.data)

    def test_common_and_short_passwords_are_rejected(self):
        csrf = self._csrf()
        for password in ("short", "password123"):
            response = self.client.post(
                "/auth/register",
                data={
                    "csrf_token": csrf,
                    "name": "Weak User",
                    "phone_number": f"+998 90 111 11 {len(password):02d}",
                    "password": password,
                },
            )
            self.assertEqual(response.status_code, 200)
        with self.app.app_context():
            self.assertIsNone(User.query.filter_by(phone_number="+9989011111105").first())
            self.assertIsNone(User.query.filter_by(phone_number="+9989011111111").first())

    def test_registration_rejects_malformed_recovery_email_addresses(self):
        csrf = self._csrf()
        invalid_emails = (
            "@",
            "patient@",
            "@example.test",
            "patient@@example.test",
            "patient..name@example.test",
            "patient@example",
            "patient@-example.test",
        )
        for index, email in enumerate(invalid_emails):
            response = self.client.post(
                "/auth/register",
                data={
                    "csrf_token": csrf,
                    "name": f"Synthetic User {index}",
                    "phone_number": f"+998 90 000 00 {index:02d}",
                    "recovery_email": email,
                    "password": "SyntheticSecure!2026",
                },
            )
            self.assertEqual(response.status_code, 200, email)
        with self.app.app_context():
            self.assertEqual(
                User.query.filter(User.phone_number.like("+9989000000%")).count(), 0
            )

    def test_session_cookie_is_http_only_secure_and_same_site(self):
        response = self._login("patient@example.test")
        self.assertEqual(response.status_code, 302)
        cookie = response.headers.get("Set-Cookie", "")
        self.assertIn("HttpOnly", cookie)
        self.assertIn("Secure", cookie)
        self.assertIn("SameSite=Lax", cookie)

    def test_login_rotates_and_revokes_existing_session(self):
        self._login("patient@example.test")
        first_token = self.client.get_cookie("pharmacy_session").value
        self._login("patient@example.test")
        second_token = self.client.get_cookie("pharmacy_session").value
        self.assertNotEqual(first_token, second_token)
        with self.app.app_context():
            rows = AuthSession.query.order_by(AuthSession.id).all()
            self.assertEqual(len(rows), 2)
            self.assertIsNotNone(rows[0].revoked_at)
            self.assertIsNone(rows[1].revoked_at)

    def test_logout_revokes_server_side_session(self):
        self._login("patient@example.test")
        old_token = self.client.get_cookie("pharmacy_session").value
        with self.client:
            dashboard = self.client.get("/dashboard")
            self.assertEqual(dashboard.status_code, 200)
            csrf = re.search(rb'name="csrf_token" value="([^"]+)"', dashboard.data).group(1).decode()
            self.client.post("/auth/logout", data={"csrf_token": csrf})
            self.client.set_cookie("pharmacy_session", old_token)
            old_page = self.client.get("/dashboard")
            self.assertEqual(old_page.status_code, 302)
        with self.app.app_context():
            self.assertEqual(AuthSession.query.filter(AuthSession.revoked_at.isnot(None)).count(), 1)

    def test_patient_cannot_read_another_patients_prescription(self):
        self._login_as("other@example.test")
        response = self.client.get("/prescriptions")
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(b"Dori A", response.data)

    def test_patient_cannot_access_admin_panel_and_denial_is_audited(self):
        self._login_as("patient@example.test")
        response = self.client.get("/admin/users")
        self.assertEqual(response.status_code, 403)
        with self.app.app_context():
            denial = AuditLog.query.filter_by(
                event="authorization_denied", result="denied"
            ).one()
            self.assertEqual(denial.user_id, self.patient_id)
            self.assertTrue(denial.ip_address)

    def test_unknown_patient_mutation_endpoint_is_denied_by_default(self):
        self._login_as("other@example.test")
        response = self.client.put(
            f"/patients/{self.patient_id}",
            json={"name": "Modified", "role": "doctor"},
        )
        self.assertEqual(response.status_code, 404)
        with self.app.app_context():
            patient = db.session.get(User, self.patient_id)
            self.assertEqual(patient.name, "patient")
            self.assertEqual(patient.role, "patient")

    def test_patient_cannot_read_another_patients_prescription_detail(self):
        self._login_as("other@example.test")
        self.assertEqual(
            self.client.get(f"/prescriptions/{self.prescription_id}").status_code,
            404,
        )
        self._login_as("patient@example.test")
        self.assertEqual(
            self.client.get(f"/prescriptions/{self.prescription_id}").status_code,
            200,
        )

    def test_doctor_cannot_read_prescription_after_patient_assignment_is_removed(self):
        self._login_as("doctor@example.test")
        before_removal = self.client.get("/prescriptions")
        self.assertEqual(before_removal.status_code, 200)
        self.assertIn(b"Dori A", before_removal.data)

        with self.app.app_context():
            assignment = DoctorPatientAssignment.query.filter_by(
                doctor_id=self.doctor_id,
                patient_id=self.patient_id,
            ).one()
            db.session.delete(assignment)
            db.session.commit()

        after_removal = self.client.get("/prescriptions")
        self.assertEqual(after_removal.status_code, 200)
        self.assertNotIn(b"Dori A", after_removal.data)
        self.assertEqual(
            self.client.get(f"/prescriptions/{self.prescription_id}").status_code,
            404,
        )

    def test_doctor_can_edit_own_active_prescription_with_totp(self):
        self._login(
            "doctor@example.test",
            totp_code=pyotp.TOTP(self.doctor_secret).now(),
        )
        detail = self.client.get(f"/prescriptions/{self.prescription_id}")
        self.assertEqual(detail.status_code, 200)
        self.assertIn(b"Retseptni tahrirlash", detail.data)
        csrf = re.search(
            rb'name="csrf_token" value="([^"]+)"', detail.data
        ).group(1).decode()

        response = self.client.post(
            f"/prescriptions/{self.prescription_id}/edit",
            data={
                "csrf_token": csrf,
                "totp_code": pyotp.TOTP(self.doctor_secret).now(),
                "medicine": "Synthetic updated medicine",
                "dosage": "Twice daily",
                "instructions": "Synthetic instructions",
            },
        )
        self.assertEqual(response.status_code, 302)
        with self.app.app_context():
            prescription = db.session.get(Prescription, self.prescription_id)
            self.assertEqual(prescription.medicine, "Synthetic updated medicine")
            self.assertEqual(prescription.dosage, "Twice daily")
            self.assertEqual(prescription.instructions, "Synthetic instructions")
            self.assertEqual(
                AuditLog.query.filter_by(
                    event="prescription_updated", result="success"
                ).count(),
                1,
            )

    def test_doctor_can_cancel_own_active_prescription_without_deleting_record(self):
        self._login(
            "doctor@example.test",
            totp_code=pyotp.TOTP(self.doctor_secret).now(),
        )
        detail = self.client.get(f"/prescriptions/{self.prescription_id}")
        self.assertIn(b"Retseptni bekor qilish", detail.data)
        csrf = re.search(
            rb'name="csrf_token" value="([^"]+)"', detail.data
        ).group(1).decode()
        response = self.client.post(
            f"/prescriptions/{self.prescription_id}/cancel",
            data={
                "csrf_token": csrf,
                "totp_code": pyotp.TOTP(self.doctor_secret).now(),
                "reason": "Synthetic clinical correction",
            },
        )
        self.assertEqual(response.status_code, 302)
        with self.app.app_context():
            prescription = db.session.get(Prescription, self.prescription_id)
            self.assertIsNotNone(prescription)
            self.assertEqual(prescription.status, "active")
            self.assertIsNotNone(prescription.cancelled_at)
            self.assertEqual(
                prescription.cancellation_reason, "Synthetic clinical correction"
            )
            self.assertEqual(
                AuditLog.query.filter_by(
                    event="prescription_cancelled", result="success"
                ).count(),
                1,
            )
        detail = self.client.get(f"/prescriptions/{self.prescription_id}")
        self.assertIn(b"Bekor qilingan", detail.data)
        self.assertNotIn(b"Retseptni tahrirlash", detail.data)
        self.assertNotIn(b"Retseptni bekor qilish", detail.data)

    def test_prescription_cancellation_requires_totp_and_a_reason(self):
        self._login(
            "doctor@example.test",
            totp_code=pyotp.TOTP(self.doctor_secret).now(),
        )
        invalid_totp = self.client.post(
            f"/prescriptions/{self.prescription_id}/cancel",
            data={
                "csrf_token": self._csrf(),
                "totp_code": "000000",
                "reason": "Synthetic clinical correction",
            },
        )
        self.assertEqual(invalid_totp.status_code, 403)
        missing_reason = self.client.post(
            f"/prescriptions/{self.prescription_id}/cancel",
            data={
                "csrf_token": self._csrf(),
                "totp_code": pyotp.TOTP(self.doctor_secret).now(),
                "reason": " ",
            },
        )
        self.assertEqual(missing_reason.status_code, 302)
        with self.app.app_context():
            prescription = db.session.get(Prescription, self.prescription_id)
            self.assertIsNone(prescription.cancelled_at)
            self.assertEqual(
                AuditLog.query.filter_by(
                    event="prescription_cancel_mfa_denied", result="denied"
                ).count(),
                1,
            )

    def test_prescription_cancellation_requires_doctor_role_and_current_assignment(self):
        self._login_as("patient@example.test")
        patient_attempt = self.client.post(
            f"/prescriptions/{self.prescription_id}/cancel",
            data={
                "csrf_token": self._csrf(),
                "totp_code": "123456",
                "reason": "Synthetic cancellation",
            },
        )
        self.assertEqual(patient_attempt.status_code, 403)

        self._login(
            "doctor@example.test",
            totp_code=pyotp.TOTP(self.doctor_secret).now(),
        )
        with self.app.app_context():
            assignment = DoctorPatientAssignment.query.filter_by(
                doctor_id=self.doctor_id,
                patient_id=self.patient_id,
            ).one()
            db.session.delete(assignment)
            db.session.commit()
        doctor_attempt = self.client.post(
            f"/prescriptions/{self.prescription_id}/cancel",
            data={
                "csrf_token": self._csrf(),
                "totp_code": pyotp.TOTP(self.doctor_secret).now(),
                "reason": "Synthetic cancellation",
            },
        )
        self.assertEqual(doctor_attempt.status_code, 404)
        with self.app.app_context():
            self.assertIsNone(
                db.session.get(Prescription, self.prescription_id).cancelled_at
            )

    def test_dispensed_prescription_cannot_be_cancelled(self):
        with self.app.app_context():
            prescription = db.session.get(Prescription, self.prescription_id)
            prescription.status = "dispensed"
            db.session.commit()
        self._login(
            "doctor@example.test",
            totp_code=pyotp.TOTP(self.doctor_secret).now(),
        )
        response = self.client.post(
            f"/prescriptions/{self.prescription_id}/cancel",
            data={
                "csrf_token": self._csrf(),
                "totp_code": pyotp.TOTP(self.doctor_secret).now(),
                "reason": "Synthetic cancellation",
            },
        )
        self.assertEqual(response.status_code, 409)
        with self.app.app_context():
            prescription = db.session.get(Prescription, self.prescription_id)
            self.assertEqual(prescription.status, "dispensed")
            self.assertIsNone(prescription.cancelled_at)

    def test_cancelled_prescription_cannot_be_edited_or_dispensed(self):
        with self.app.app_context():
            prescription = db.session.get(Prescription, self.prescription_id)
            prescription.cancelled_at = utcnow()
            prescription.cancellation_reason = "Synthetic cancellation"
            db.session.commit()

        self._login(
            "doctor@example.test",
            totp_code=pyotp.TOTP(self.doctor_secret).now(),
        )
        edit = self.client.post(
            f"/prescriptions/{self.prescription_id}/edit",
            data={
                "csrf_token": self._csrf(),
                "totp_code": pyotp.TOTP(self.doctor_secret).now(),
                "medicine": "Synthetic changed medicine",
                "dosage": "Once",
            },
        )
        self.assertEqual(edit.status_code, 409)

        self._login_as("pharmacist@example.test")
        dispense = self.client.post(
            f"/prescriptions/{self.prescription_id}/dispense",
            data={"csrf_token": self._csrf()},
        )
        self.assertEqual(dispense.status_code, 404)
        with self.app.app_context():
            prescription = db.session.get(Prescription, self.prescription_id)
            self.assertEqual(prescription.status, "active")
            self.assertIsNotNone(prescription.cancelled_at)
            self.assertEqual(PrescriptionDispense.query.count(), 0)

    def test_edit_validation_rejects_empty_prescription_fields(self):
        self._login(
            "doctor@example.test",
            totp_code=pyotp.TOTP(self.doctor_secret).now(),
        )
        response = self.client.post(
            f"/prescriptions/{self.prescription_id}/edit",
            data={
                "csrf_token": self._csrf(),
                "totp_code": pyotp.TOTP(self.doctor_secret).now(),
                "medicine": " ",
                "dosage": "Once",
            },
        )
        self.assertEqual(response.status_code, 302)
        with self.app.app_context():
            self.assertEqual(
                db.session.get(Prescription, self.prescription_id).medicine,
                "Dori A",
            )

    def test_backup_code_cannot_authorize_doctor_prescription_write_or_edit(self):
        self._login(
            "doctor@example.test",
            totp_code=pyotp.TOTP(self.doctor_secret).now(),
        )
        backup_code = "SYNTHETIC1234"
        with self.app.app_context():
            db.session.add(
                BackupCode(
                    user_id=self.doctor_id,
                    code_hash=hash_password(backup_code),
                )
            )
            db.session.commit()

        create = self.client.post(
            "/prescriptions",
            data={
                "csrf_token": self._csrf(),
                "patient_email": "patient@example.test",
                "medicine": "Synthetic medicine",
                "dosage": "Once",
                "totp_code": backup_code,
            },
        )
        self.assertEqual(create.status_code, 403)
        edit = self.client.post(
            f"/prescriptions/{self.prescription_id}/edit",
            data={
                "csrf_token": self._csrf(),
                "medicine": "Synthetic changed medicine",
                "dosage": "Once",
                "totp_code": backup_code,
            },
        )
        self.assertEqual(edit.status_code, 403)
        with self.app.app_context():
            self.assertEqual(Prescription.query.count(), 1)
            self.assertEqual(
                db.session.get(Prescription, self.prescription_id).medicine,
                "Dori A",
            )
            self.assertIsNone(
                BackupCode.query.filter_by(user_id=self.doctor_id).one().used_at
            )

    def test_prescription_edit_requires_a_current_doctor_assignment(self):
        self._login(
            "doctor@example.test",
            totp_code=pyotp.TOTP(self.doctor_secret).now(),
        )
        with self.app.app_context():
            assignment = DoctorPatientAssignment.query.filter_by(
                doctor_id=self.doctor_id,
                patient_id=self.patient_id,
            ).one()
            db.session.delete(assignment)
            db.session.commit()
        response = self.client.post(
            f"/prescriptions/{self.prescription_id}/edit",
            data={
                "csrf_token": self._csrf(),
                "totp_code": pyotp.TOTP(self.doctor_secret).now(),
                "medicine": "Unauthorized synthetic change",
                "dosage": "Once",
            },
        )
        self.assertEqual(response.status_code, 404)
        with self.app.app_context():
            self.assertEqual(
                db.session.get(Prescription, self.prescription_id).medicine,
                "Dori A",
            )

    def test_prescription_edit_is_restricted_to_the_authoring_doctor(self):
        self._login_as("other@example.test")
        response = self.client.post(
            f"/prescriptions/{self.prescription_id}/edit",
            data={
                "csrf_token": self._csrf(),
                "totp_code": "123456",
                "medicine": "Unauthorized synthetic change",
                "dosage": "Once",
            },
        )
        self.assertEqual(response.status_code, 403)
        with self.app.app_context():
            self.assertEqual(
                db.session.get(Prescription, self.prescription_id).medicine,
                "Dori A",
            )

    def test_dispensed_prescription_cannot_be_edited(self):
        with self.app.app_context():
            prescription = db.session.get(Prescription, self.prescription_id)
            prescription.status = "dispensed"
            db.session.commit()
        self._login(
            "doctor@example.test",
            totp_code=pyotp.TOTP(self.doctor_secret).now(),
        )
        response = self.client.post(
            f"/prescriptions/{self.prescription_id}/edit",
            data={
                "csrf_token": self._csrf(),
                "totp_code": pyotp.TOTP(self.doctor_secret).now(),
                "medicine": "Unauthorized synthetic change",
                "dosage": "Once",
            },
        )
        self.assertEqual(response.status_code, 409)
        with self.app.app_context():
            self.assertEqual(
                db.session.get(Prescription, self.prescription_id).medicine,
                "Dori A",
            )

    def test_patient_cannot_dispense_prescription(self):
        self._login_as("patient@example.test")
        response = self.client.post(
            f"/prescriptions/{self.prescription_id}/dispense",
            data={"csrf_token": self._csrf()},
        )
        self.assertEqual(response.status_code, 403)

    def test_doctor_must_submit_valid_totp_to_write_prescription(self):
        response = self._login("doctor@example.test", totp_code=pyotp.TOTP(self.doctor_secret).now())
        self.assertEqual(response.status_code, 302)
        response = self.client.post(
            "/prescriptions",
            data={
                "csrf_token": self._csrf(),
                "patient_email": "patient@example.test",
                "medicine": "Dori B",
                "dosage": "Kuniga 1 marta",
                "totp_code": "000000",
            },
        )
        self.assertEqual(response.status_code, 403)
        with self.app.app_context():
            self.assertEqual(Prescription.query.count(), 1)

    def test_doctor_without_enabled_totp_cannot_create_prescription(self):
        with self.app.app_context():
            doctor = db.session.get(User, self.doctor_id)
            doctor.totp_enabled = False
            db.session.commit()
        self._login_as("doctor@example.test")
        response = self.client.post(
            "/prescriptions",
            data={
                "csrf_token": self._csrf(),
                "patient_email": "patient@example.test",
                "medicine": "Dori B",
                "dosage": "Kuniga 1 marta",
                "totp_code": "",
            },
        )
        self.assertEqual(response.status_code, 403)
        with self.app.app_context():
            self.assertEqual(Prescription.query.count(), 1)

    def test_doctor_cannot_create_prescription_for_unassigned_patient(self):
        self._login(
            "doctor@example.test",
            totp_code=pyotp.TOTP(self.doctor_secret).now(),
        )
        response = self.client.post(
            "/prescriptions",
            data={
                "csrf_token": self._csrf(),
                "patient_email": "other@example.test",
                "medicine": "Dori C",
                "dosage": "Kuniga 1 marta",
                "totp_code": pyotp.TOTP(self.doctor_secret).now(),
            },
        )
        self.assertEqual(response.status_code, 404)
        with self.app.app_context():
            self.assertEqual(Prescription.query.count(), 1)
            self.assertEqual(
                AuditLog.query.filter_by(
                    event="prescription_create_denied", result="denied"
                ).count(),
                1,
            )

    def test_doctor_with_recent_totp_can_write_prescription(self):
        self._login("doctor@example.test", totp_code=pyotp.TOTP(self.doctor_secret).now())
        response = self.client.post(
            "/prescriptions",
            data={
                "csrf_token": self._csrf(),
                "patient_email": "patient@example.test",
                "medicine": "Dori B",
                "dosage": "Kuniga 1 marta",
                "totp_code": pyotp.TOTP(self.doctor_secret).now(),
            },
        )
        self.assertEqual(response.status_code, 302)
        with self.app.app_context():
            self.assertEqual(Prescription.query.count(), 2)

    def test_pharmacist_can_dispense_once_only(self):
        self._login_as("pharmacist@example.test")
        first = self.client.post(
            f"/prescriptions/{self.prescription_id}/dispense",
            data={"csrf_token": self._csrf()},
        )
        self.assertEqual(first.status_code, 302)
        second = self.client.post(
            f"/prescriptions/{self.prescription_id}/dispense",
            data={"csrf_token": self._csrf()},
        )
        self.assertEqual(second.status_code, 404)
        with self.app.app_context():
            item = db.session.get(Prescription, self.prescription_id)
            self.assertEqual(item.status, "dispensed")
            self.assertEqual(AuditLog.query.filter_by(event="prescription_dispensed").count(), 1)
            self.assertEqual(
                PrescriptionDispense.query.filter_by(
                    prescription_id=self.prescription_id
                ).count(),
                1,
            )
            self.assertEqual(
                AuditLog.query.filter_by(
                    event="prescription_dispense_denied", result="denied"
                ).count(),
                1,
            )

    def test_prescription_dispense_table_rejects_duplicate_rows(self):
        self._login_as("pharmacist@example.test")
        response = self.client.post(
            f"/prescriptions/{self.prescription_id}/dispense",
            data={"csrf_token": self._csrf()},
        )
        self.assertEqual(response.status_code, 302)
        with self.app.app_context():
            db.session.add(
                PrescriptionDispense(
                    prescription_id=self.prescription_id,
                    dispensed_by=self.pharmacist_id,
                )
            )
            with self.assertRaises(IntegrityError):
                db.session.flush()
            db.session.rollback()

    def test_concurrent_dispense_requests_succeed_exactly_once(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            database_path = Path(temporary_directory, "concurrent-dispense.db").as_posix()
            app = create_app(
                {
                    "TESTING": True,
                    "SECRET_KEY": "test-key-not-for-production",
                    "SQLALCHEMY_DATABASE_URI": f"sqlite:///{database_path}",
                    "SQLALCHEMY_ENGINE_OPTIONS": {
                        "connect_args": {"timeout": 15},
                    },
                    "COOKIE_SECURE": True,
                    "TRUSTED_HOSTS": None,
                }
            )
            try:
                with app.app_context():
                    db.create_all()
                    patient = self._user("race-patient@example.test", "patient")
                    doctor = self._user("race-doctor@example.test", "doctor")
                    self._user("race-pharmacist@example.test", "pharmacist")
                    prescription = Prescription(
                        patient_id=patient.id,
                        doctor_id=doctor.id,
                        medicine="Race test medicine",
                        dosage="Once",
                    )
                    db.session.add(prescription)
                    db.session.commit()
                    prescription_id = prescription.id

                clients = []
                for _ in range(2):
                    client = app.test_client()
                    client.environ_base["wsgi.url_scheme"] = "https"
                    login_page = client.get("/auth/login")
                    csrf = re.search(
                        rb'name="csrf_token" value="([^"]+)"', login_page.data
                    ).group(1).decode()
                    login = client.post(
                        "/auth/login",
                        data={
                            "csrf_token": csrf,
                            "email": "race-pharmacist@example.test",
                            "role": "pharmacist",
                            "password": "GoodPassword!42",
                        },
                    )
                    self.assertEqual(login.status_code, 302)
                    dashboard = client.get("/dashboard")
                    csrf = re.search(
                        rb'name="csrf_token" value="([^"]+)"', dashboard.data
                    ).group(1).decode()
                    clients.append((client, csrf))

                barrier = Barrier(2)

                def attempt_dispense(client, csrf):
                    barrier.wait(timeout=10)
                    return client.post(
                        f"/prescriptions/{prescription_id}/dispense",
                        data={"csrf_token": csrf},
                    )

                with ThreadPoolExecutor(max_workers=2) as executor:
                    responses = list(
                        executor.map(
                            lambda pair: attempt_dispense(*pair),
                            clients,
                        )
                    )

                self.assertCountEqual(
                    [response.status_code for response in responses],
                    [302, 404],
                )
                with app.app_context():
                    item = db.session.get(Prescription, prescription_id)
                    self.assertEqual(item.status, "dispensed")
                    self.assertEqual(
                        PrescriptionDispense.query.filter_by(
                            prescription_id=prescription_id
                        ).count(),
                        1,
                    )
                    self.assertEqual(
                        AuditLog.query.filter_by(event="prescription_dispensed").count(),
                        1,
                    )
                    self.assertEqual(
                        AuditLog.query.filter_by(
                            event="prescription_dispense_denied"
                        ).count(),
                        1,
                    )
            finally:
                with app.app_context():
                    db.session.remove()
                    db.engine.dispose()

    def test_admin_has_no_clinical_prescription_access_or_dispense_permission(self):
        self._login_as("admin@example.test")
        response = self.client.get("/prescriptions")
        self.assertEqual(response.status_code, 403)
        response = self.client.post(
            f"/prescriptions/{self.prescription_id}/dispense",
            data={"csrf_token": self._csrf()},
        )
        self.assertEqual(response.status_code, 403)
        with self.app.app_context():
            self.assertEqual(
                AuditLog.query.filter_by(
                    event="authorization_denied", result="denied"
                ).count(),
                2,
            )
            self.assertEqual(
                db.session.get(Prescription, self.prescription_id).status,
                "active",
            )

    def test_patient_can_disable_optional_totp_only_with_current_code(self):
        with self.app.app_context():
            patient = db.session.get(User, self.patient_id)
            patient.totp_secret = pyotp.random_base32()
            patient.totp_enabled = True
            db.session.add(
                BackupCode(
                    user_id=patient.id,
                    code_hash=hash_password("BACKUP1234"),
                )
            )
            db.session.commit()
            secret = patient.totp_secret
        self._login(
            "patient@example.test",
            totp_code=pyotp.TOTP(secret).now(),
        )
        response = self.client.post(
            "/auth/totp/disable",
            data={"csrf_token": self._csrf(), "totp_code": "invalid-code"},
        )
        self.assertEqual(response.status_code, 403)
        response = self.client.post(
            "/auth/totp/disable",
            data={
                "csrf_token": self._csrf(),
                "totp_code": pyotp.TOTP(secret).now(),
            },
        )
        self.assertEqual(response.status_code, 302)
        with self.app.app_context():
            patient = db.session.get(User, self.patient_id)
            self.assertFalse(patient.totp_enabled)
            self.assertIsNone(patient.totp_secret)
            self.assertEqual(BackupCode.query.filter_by(user_id=patient.id).count(), 0)
            self.assertEqual(
                AuditLog.query.filter_by(event="totp_disabled", result="success").count(),
                1,
            )
        dashboard = self.client.get("/dashboard")
        csrf = re.search(rb'name="csrf_token" value="([^"]+)"', dashboard.data).group(1).decode()
        self.client.post("/auth/logout", data={"csrf_token": csrf})
        self.assertEqual(self._login("patient@example.test").status_code, 302)

    def test_patient_can_enable_optional_totp_and_use_it_at_login(self):
        self._login_as("patient@example.test")
        setup = self.client.get("/auth/totp/setup")
        secret_match = re.search(rb"<code>([A-Z2-7]+)</code>", setup.data)
        self.assertIsNotNone(secret_match)
        secret = secret_match.group(1).decode()
        csrf = re.search(rb'name="csrf_token" value="([^"]+)"', setup.data).group(1).decode()
        enabled = self.client.post(
            "/auth/totp/setup",
            data={
                "csrf_token": csrf,
                "totp_code": pyotp.TOTP(secret).now(),
            },
        )
        self.assertEqual(enabled.status_code, 302)
        codes_page = self.client.get("/auth/totp/setup")
        self.assertEqual(codes_page.data.count(b"<li><code>"), 10)
        with self.app.app_context():
            patient = db.session.get(User, self.patient_id)
            self.assertTrue(patient.totp_enabled)
            self.assertEqual(BackupCode.query.filter_by(user_id=patient.id).count(), 10)
            self.assertEqual(
                AuditLog.query.filter_by(event="totp_enabled", result="success").count(),
                1,
            )
        csrf = self._csrf()
        self.client.post("/auth/logout", data={"csrf_token": csrf})
        self.assertIn(b"Kirish amalga oshmadi", self._login("patient@example.test").data)
        self.assertEqual(
            self._login(
                "patient@example.test",
                totp_code=pyotp.TOTP(secret).now(),
            ).status_code,
            302,
        )

    def test_backup_codes_can_be_rotated_and_used_once_for_login_recovery(self):
        self._login_as("patient@example.test")
        setup_page = self.client.get("/auth/totp/setup")
        secret = re.search(rb"<code>([A-Z2-7]+)</code>", setup_page.data).group(1).decode()
        csrf = re.search(
            rb'name="csrf_token" value="([^"]+)"', setup_page.data
        ).group(1).decode()
        enabled = self.client.post(
            "/auth/totp/setup",
            data={
                "csrf_token": csrf,
                "totp_code": pyotp.TOTP(secret).now(),
            },
        )
        self.assertEqual(enabled.status_code, 302)
        codes_page = self.client.get("/auth/totp/setup")
        old_code = re.search(
            rb"<li><code>([A-F0-9]+)</code></li>", codes_page.data
        ).group(1).decode()

        csrf = re.search(
            rb'name="csrf_token" value="([^"]+)"', codes_page.data
        ).group(1).decode()
        rotated = self.client.post(
            "/auth/totp/setup",
            data={
                "csrf_token": csrf,
                "action": "rotate_backup_codes",
                "totp_code": pyotp.TOTP(secret).now(),
            },
        )
        self.assertEqual(rotated.status_code, 302)
        new_codes_page = self.client.get("/auth/totp/setup")
        new_code = re.search(
            rb"<li><code>([A-F0-9]+)</code></li>", new_codes_page.data
        ).group(1).decode()
        self.assertNotEqual(old_code, new_code)

        csrf = re.search(
            rb'name="csrf_token" value="([^"]+)"', new_codes_page.data
        ).group(1).decode()
        self.client.post("/auth/logout", data={"csrf_token": csrf})
        recovered_login = self._login(
            "patient@example.test", totp_code=new_code
        )
        self.assertEqual(recovered_login.status_code, 302)
        csrf = self._csrf()
        self.client.post("/auth/logout", data={"csrf_token": csrf})
        reused_code = self._login(
            "patient@example.test", totp_code=new_code
        )
        self.assertEqual(reused_code.status_code, 200)
        self.assertIn(b"Kirish amalga oshmadi", reused_code.data)

    def test_doctor_cannot_disable_mandatory_totp(self):
        self._login(
            "doctor@example.test",
            totp_code=pyotp.TOTP(self.doctor_secret).now(),
        )
        response = self.client.post(
            "/auth/totp/disable",
            data={
                "csrf_token": self._csrf(),
                "totp_code": pyotp.TOTP(self.doctor_secret).now(),
            },
        )
        self.assertEqual(response.status_code, 403)
        with self.app.app_context():
            doctor = db.session.get(User, self.doctor_id)
            self.assertTrue(doctor.totp_enabled)

    def test_platform_admin_cannot_disable_totp(self):
        self._login_as("admin@example.test")
        with self.app.app_context():
            admin = db.session.get(User, self.admin_id)
            code = pyotp.TOTP(admin.totp_secret).now()
        response = self.client.post(
            "/auth/totp/disable",
            data={"csrf_token": self._csrf(), "totp_code": code},
        )
        self.assertEqual(response.status_code, 403)
        with self.app.app_context():
            admin = db.session.get(User, self.admin_id)
            self.assertTrue(admin.totp_enabled)


    def test_admin_cannot_change_own_role(self):
        self._login_as("admin@example.test")
        response = self.client.post(
            f"/admin/users/{self.admin_id}/role",
            data={"csrf_token": self._csrf(), "role": "patient"},
        )
        self.assertEqual(response.status_code, 403)
        with self.app.app_context():
            admin = db.session.get(User, self.admin_id)
            self.assertEqual(admin.role, "patient")
            self.assertTrue(admin.is_platform_admin)

    def test_domain_role_assignment_cannot_grant_platform_admin(self):
        self._login_as("admin@example.test")
        response = self.client.post(
            f"/admin/users/{self.patient_id}/role",
            data={"csrf_token": self._csrf(), "role": "admin"},
        )
        self.assertEqual(response.status_code, 403)
        with self.app.app_context():
            patient = db.session.get(User, self.patient_id)
            self.assertEqual(patient.role, "patient")
            self.assertFalse(patient.is_platform_admin)
            self.assertEqual(
                AuditLog.query.filter_by(
                    event="role_change_denied", result="denied"
                ).count(),
                1,
            )

    def test_platform_admin_assigns_only_domain_roles_and_syncs_user_role(self):
        self._login_as("admin@example.test")
        response = self.client.post(
            f"/admin/users/{self.patient_id}/role",
            data={"csrf_token": self._csrf(), "role": "doctor"},
        )
        self.assertEqual(response.status_code, 302)
        with self.app.app_context():
            patient = db.session.get(User, self.patient_id)
            self.assertEqual(patient.role, "doctor")
            self.assertEqual(patient.user_roles.role.name, "doctor")
            self.assertEqual(patient.user_roles.assigned_by, self.admin_id)
            self.assertEqual(
                AuditLog.query.filter_by(event="role_changed", result="success").count(),
                1,
            )

    def test_admin_can_block_user_and_block_revokes_their_session(self):
        other_client = self.app.test_client()
        other_client.environ_base["wsgi.url_scheme"] = "https"
        csrf_response = other_client.get("/auth/login")
        csrf = re.search(rb'name="csrf_token" value="([^"]+)"', csrf_response.data).group(1).decode()
        other_client.post(
            "/auth/login",
            data={"csrf_token": csrf, "email": "patient@example.test", "password": "GoodPassword!42"},
        )
        self._login_as("admin@example.test")
        response = self.client.post(
            f"/admin/users/{self.patient_id}/status",
            data={"csrf_token": self._csrf(), "is_active": "false"},
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(other_client.get("/dashboard").status_code, 302)
        with self.app.app_context():
            self.assertFalse(db.session.get(User, self.patient_id).is_active)
            self.assertIsNotNone(AuthSession.query.filter_by(user_id=self.patient_id).one().revoked_at)

    def test_admin_can_view_active_sessions(self):
        self._login_as("admin@example.test")
        response = self.client.get("/admin/sessions")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Faol sessiyalar", response.data)

    def test_admin_assignment_limits_doctor_patient_picker(self):
        self._login_as("admin@example.test")
        assigned = self.client.post(
            "/admin/doctor-patients",
            data={
                "csrf_token": self._csrf(),
                "doctor_id": self.doctor_id,
                "patient_id": self.other_patient_id,
            },
        )
        self.assertEqual(assigned.status_code, 302)
        csrf = self._csrf()
        self.client.post("/auth/logout", data={"csrf_token": csrf})
        self._login(
            "doctor@example.test",
            totp_code=pyotp.TOTP(self.doctor_secret).now(),
        )
        response = self.client.get("/prescriptions")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"other@example.test", response.data)
        with self.app.app_context():
            self.assertEqual(
                DoctorPatientAssignment.query.filter_by(
                    doctor_id=self.doctor_id, patient_id=self.other_patient_id
                ).count(),
                1,
            )

    def test_csrf_without_token_is_rejected(self):
        self._login_as("admin@example.test")
        response = self.client.post(f"/admin/users/{self.patient_id}/role", data={"role": "doctor"})
        self.assertEqual(response.status_code, 400)
        with self.app.app_context():
            self.assertEqual(db.session.get(User, self.patient_id).role, "patient")

    def test_password_reset_response_does_not_disclose_email_existence(self):
        csrf = self._csrf()
        known = self.client.post(
            "/auth/forgot-password",
            data={"csrf_token": csrf, "email": "patient@example.test"},
            follow_redirects=True,
        )
        self.assertIn(b"Agar bu telefon raqami", known.data)
        csrf = self._csrf()
        unknown = self.client.post(
            "/auth/forgot-password",
            data={"csrf_token": csrf, "email": "unknown@example.test"},
            follow_redirects=True,
        )
        self.assertIn(b"Agar bu telefon raqami", unknown.data)
        with self.app.app_context():
            reset = PasswordReset.query.first()
            self.assertIsNotNone(reset)
            self.assertEqual(len(reset.token_hash), 64)
            self.assertGreater(reset.expires_at, utcnow().replace(tzinfo=None))

    def test_password_reset_requests_are_rate_limited_per_account(self):
        csrf = self._csrf()
        for _ in range(3):
            response = self.client.post(
                "/auth/forgot-password",
                data={"csrf_token": csrf, "email": "patient@example.test"},
            )
            self.assertEqual(response.status_code, 302)
        limited = self.client.post(
            "/auth/forgot-password",
            data={"csrf_token": csrf, "email": "patient@example.test"},
        )
        self.assertEqual(limited.status_code, 302)
        with self.app.app_context():
            self.assertEqual(
                PasswordReset.query.filter_by(user_id=self.patient_id).count(), 3
            )
            self.assertEqual(
                AuditLog.query.filter_by(
                    event="password_reset_rate_limited", result="denied"
                ).count(),
                1,
            )

    def test_phone_password_reset_uses_optional_recovery_email(self):
        with self.app.app_context():
            patient = db.session.get(User, self.patient_id)
            patient.phone_number = "+998905551122"
            patient.recovery_email = "recovery@example.test"
            self.app.config["SMTP_HOST"] = "smtp.example.test"
            self.app.config["SMTP_PORT"] = 587
            self.app.config["MAIL_FROM"] = "no-reply@example.test"
            db.session.commit()

        with patch("app.routes.smtplib.SMTP") as smtp_factory:
            response = self.client.post(
                "/auth/forgot-password",
                data={
                    "csrf_token": self._csrf(),
                    "identifier": "+998 90 555 11 22",
                },
            )
        self.assertEqual(response.status_code, 302)
        sent_message = (
            smtp_factory.return_value.__enter__.return_value.send_message.call_args.args[0]
        )
        self.assertEqual(sent_message["To"], "recovery@example.test")
        with self.app.app_context():
            self.assertEqual(PasswordReset.query.filter_by(user_id=self.patient_id).count(), 1)

    def test_phone_password_reset_without_recovery_email_does_not_create_token(self):
        with self.app.app_context():
            patient = db.session.get(User, self.patient_id)
            patient.phone_number = "+998905551122"
            patient.recovery_email = None
            patient.email = None
            db.session.commit()
        response = self.client.post(
            "/auth/forgot-password",
            data={
                "csrf_token": self._csrf(),
                "identifier": "+998 90 555 11 22",
            },
            follow_redirects=True,
        )
        self.assertIn(b"SMS orqali tiklash hozircha mavjud emas", response.data)
        with self.app.app_context():
            self.assertEqual(PasswordReset.query.filter_by(user_id=self.patient_id).count(), 0)
            self.assertEqual(
                AuditLog.query.filter_by(
                    event="password_reset_unavailable", result="denied"
                ).count(),
                1,
            )

    def test_password_reset_token_is_usable_once_and_revokes_sessions(self):
        self._login("patient@example.test")
        raw_token = "one-time-reset-token"
        with self.app.app_context():
            reset = PasswordReset(
                user_id=self.patient_id,
                token_hash=token_digest(raw_token),
                expires_at=utcnow() + timedelta(minutes=15),
            )
            db.session.add(reset)
            db.session.commit()

        page = self.client.get(f"/auth/reset-password/{raw_token}")
        self.assertEqual(page.status_code, 200)
        csrf = re.search(rb'name="csrf_token" value="([^"]+)"', page.data).group(1).decode()
        response = self.client.post(
            f"/auth/reset-password/{raw_token}",
            data={"csrf_token": csrf, "password": "NewSecurePassword!2026"},
        )
        self.assertEqual(response.status_code, 302)
        with self.app.app_context():
            user = db.session.get(User, self.patient_id)
            reset = PasswordReset.query.one()
            self.assertTrue(verify_password(user.password_hash, "NewSecurePassword!2026"))
            self.assertIsNotNone(reset.used_at)
            self.assertIsNotNone(AuthSession.query.filter_by(user_id=self.patient_id).one().revoked_at)
        self.assertEqual(self.client.get(f"/auth/reset-password/{raw_token}").status_code, 400)

    def test_expired_password_reset_token_is_rejected(self):
        raw_token = "expired-reset-token"
        with self.app.app_context():
            db.session.add(
                PasswordReset(
                    user_id=self.patient_id,
                    token_hash=token_digest(raw_token),
                    expires_at=utcnow() - timedelta(minutes=1),
                )
            )
            db.session.commit()
        self.assertEqual(self.client.get(f"/auth/reset-password/{raw_token}").status_code, 400)

    def test_password_reset_email_uses_configured_origin_not_request_host(self):
        with self.app.app_context():
            user = db.session.get(User, self.patient_id)
            self.app.config["SMTP_HOST"] = "smtp.example.test"
            self.app.config["SMTP_PORT"] = 587
            self.app.config["MAIL_FROM"] = "no-reply@example.test"
            with self.app.test_request_context(
                "/", base_url="https://attacker.example.test"
            ):
                with patch("app.routes.smtplib.SMTP") as smtp_factory:
                    _send_reset_email(user, "one-time-test-token")
            sent_message = (
                smtp_factory.return_value.__enter__.return_value.send_message.call_args.args[0]
            )
            body = sent_message.get_content()
            self.assertIn(
                "https://pharmacy.example.test/auth/reset-password/one-time-test-token",
                body,
            )
            self.assertNotIn("attacker.example.test", body)

    def test_untrusted_host_is_rejected(self):
        app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "test-key-not-for-production",
                "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
                "TRUSTED_HOSTS": ["localhost"],
            }
        )
        response = app.test_client().get("/", headers={"Host": "attacker.example"})
        self.assertEqual(response.status_code, 400)
        with app.app_context():
            db.session.remove()
            db.engine.dispose()

    def test_core_public_pages_work_without_google_configuration(self):
        app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "test-key-not-for-production",
                "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
                "GOOGLE_CLIENT_ID": "",
                "GOOGLE_CLIENT_SECRET": "",
            }
        )
        client = app.test_client()
        self.assertEqual(client.get("/").status_code, 200)
        login_page = client.get("/auth/login")
        self.assertEqual(login_page.status_code, 200)
        self.assertIn(b"Siz tizimga kim sifatida kirmoqchisiz", login_page.data)
        self.assertIn(b'name="identifier"', login_page.data)
        self.assertIn(b'value="pharmacist"', login_page.data)
        register_page = client.get("/auth/register")
        self.assertEqual(register_page.status_code, 200)
        self.assertIn(b'name="phone_number"', register_page.data)
        self.assertIn(b'name="recovery_email"', register_page.data)
        self.assertIn(b'value="doctor"', register_page.data)
        google = client.get("/auth/google")
        self.assertEqual(google.status_code, 302)
        self.assertEqual(google.headers["Location"], "/auth/login")
        with app.app_context():
            db.session.remove()
            db.engine.dispose()

    def test_google_callback_rejects_missing_or_mismatched_state(self):
        with self.client.session_transaction() as browser_session:
            browser_session["google_state"] = "expected"
            browser_session["google_nonce"] = "nonce"
            browser_session["google_verifier"] = "verifier"
        response = self.client.get("/auth/google/callback?state=wrong")
        self.assertEqual(response.status_code, 400)
        with self.app.app_context():
            self.assertEqual(AuditLog.query.filter_by(event="google_state_failed").count(), 1)

    def test_google_callback_rejects_missing_state(self):
        with self.client.session_transaction() as browser_session:
            browser_session["google_nonce"] = "nonce"
            browser_session["google_verifier"] = "verifier"
        response = self.client.get("/auth/google/callback?code=fake")
        self.assertEqual(response.status_code, 400)
        with self.app.app_context():
            self.assertEqual(
                AuditLog.query.filter_by(event="google_state_failed").count(), 1
            )

    def test_google_callback_rejects_invalid_id_token_signature(self):
        valid_key = RSAKey.generate_key(2048, {"kid": "google-test-key"})
        invalid_key = RSAKey.generate_key(2048, {"kid": "google-test-key"})
        signed_token = self._signed_google_token(valid_key)
        oidc_client, metadata = self._authlib_oidc_client()
        fake_google = Mock()
        fake_google.authorize_access_token.side_effect = self._verified_google_token_response(
            oidc_client, signed_token
        )
        with self.client.session_transaction() as browser_session:
            browser_session["google_state"] = "expected"
            browser_session["google_nonce"] = "nonce-value"
            browser_session["google_verifier"] = "code-verifier"
        with (
            patch.object(oauth, "create_client", return_value=fake_google),
            patch.object(oidc_client, "load_server_metadata", return_value=metadata),
            patch.object(
                oidc_client,
                "fetch_jwk_set",
                return_value={"keys": [invalid_key.as_dict(private=False)]},
            ),
        ):
            response = self.client.get("/auth/google/callback?state=expected&code=fake")
        self.assertEqual(response.status_code, 400)
        fake_google.authorize_access_token.assert_called_once_with(code_verifier="code-verifier")

    def test_google_callback_rejects_id_token_with_wrong_audience(self):
        key = RSAKey.generate_key(2048, {"kid": "google-test-key"})
        signed_token = self._signed_google_token(key, aud="attacker-client")
        oidc_client, metadata = self._authlib_oidc_client()
        fake_google = Mock()
        fake_google.authorize_access_token.side_effect = self._verified_google_token_response(
            oidc_client, signed_token
        )
        with self.client.session_transaction() as browser_session:
            browser_session["google_state"] = "expected"
            browser_session["google_nonce"] = "nonce-value"
            browser_session["google_verifier"] = "code-verifier"
        with (
            patch.object(oauth, "create_client", return_value=fake_google),
            patch.object(oidc_client, "load_server_metadata", return_value=metadata),
            patch.object(
                oidc_client,
                "fetch_jwk_set",
                return_value={"keys": [key.as_dict(private=False)]},
            ),
        ):
            response = self.client.get("/auth/google/callback?state=expected&code=fake")
        self.assertEqual(response.status_code, 400)

    def test_google_callback_links_only_cryptographically_verified_identity(self):
        key = RSAKey.generate_key(2048, {"kid": "google-test-key"})
        signed_token = self._signed_google_token(key)
        oidc_client, metadata = self._authlib_oidc_client()
        fake_google = Mock()
        fake_google.authorize_access_token.side_effect = self._verified_google_token_response(
            oidc_client, signed_token
        )
        with self.client.session_transaction() as browser_session:
            browser_session["google_state"] = "expected"
            browser_session["google_nonce"] = "nonce-value"
            browser_session["google_verifier"] = "code-verifier"
        with (
            patch.object(oauth, "create_client", return_value=fake_google),
            patch.object(oidc_client, "load_server_metadata", return_value=metadata),
            patch.object(
                oidc_client,
                "fetch_jwk_set",
                return_value={"keys": [key.as_dict(private=False)]},
            ),
        ):
            response = self.client.get("/auth/google/callback?state=expected&code=fake")
        self.assertEqual(response.status_code, 302)
        fake_google.authorize_access_token.assert_called_once_with(
            code_verifier="code-verifier"
        )
        with self.app.app_context():
            user = User.query.filter_by(email="patient@example.test").one()
            self.assertEqual(user.google_sub, "google-subject-1")
            self.assertEqual(AuthSession.query.filter_by(user_id=user.id).count(), 1)

    def test_google_totp_challenge_locks_after_five_invalid_codes(self):
        with self.app.app_context():
            doctor = User.query.filter_by(email="doctor@example.test").one()
            doctor.failed_logins = 0
            doctor.locked_until = None
            db.session.commit()
        with self.client.session_transaction() as browser_session:
            browser_session["pending_totp_user_id"] = self.doctor_id
        csrf = self._csrf()
        with self.client.session_transaction() as browser_session:
            browser_session["pending_totp_user_id"] = self.doctor_id

        statuses = []
        for _ in range(5):
            response = self.client.post(
                "/auth/totp/verify",
                data={"csrf_token": csrf, "totp_code": "invalid"},
            )
            statuses.append(response.status_code)
        self.assertEqual(statuses, [200, 200, 200, 200, 403])
        with self.app.app_context():
            doctor = db.session.get(User, self.doctor_id)
            self.assertEqual(doctor.failed_logins, 5)
            self.assertGreater(doctor.locked_until, utcnow().replace(tzinfo=None))
            self.assertEqual(AuthSession.query.filter_by(user_id=self.doctor_id).count(), 0)

    def test_locked_google_totp_challenge_audits_totp_denial(self):
        with self.app.app_context():
            doctor = db.session.get(User, self.doctor_id)
            doctor.locked_until = utcnow() + timedelta(minutes=15)
            db.session.commit()
        with self.client.session_transaction() as browser_session:
            browser_session["pending_totp_user_id"] = self.doctor_id
        response = self.client.post(
            "/auth/totp/verify",
            data={"csrf_token": self._csrf(), "totp_code": "invalid"},
        )
        self.assertEqual(response.status_code, 403)
        with self.app.app_context():
            self.assertEqual(
                AuditLog.query.filter_by(
                    event="totp_verified", result="denied"
                ).count(),
                1,
            )
            self.assertEqual(
                AuditLog.query.filter_by(
                    event="google_mfa_failed", result="denied"
                ).count(),
                1,
            )
            self.assertEqual(
                AuditLog.query.filter_by(
                    event="totp_verified", result="denied"
                ).count(),
                1,
            )

    def test_google_callback_redirects_totp_enabled_user_to_verify_pending_totp(self):
        key = RSAKey.generate_key(2048, {"kid": "google-test-key"})
        signed_token = self._signed_google_token(
            key, sub="doctor-google-sub", email="doctor@example.test", name="Doctor"
        )
        oidc_client, metadata = self._authlib_oidc_client()
        fake_google = Mock()
        fake_google.authorize_access_token.side_effect = self._verified_google_token_response(
            oidc_client, signed_token
        )
        with self.client.session_transaction() as browser_session:
            browser_session["google_state"] = "expected"
            browser_session["google_nonce"] = "nonce-value"
            browser_session["google_verifier"] = "code-verifier"
            browser_session["google_role"] = "doctor"
        with (
            patch.object(oauth, "create_client", return_value=fake_google),
            patch.object(oidc_client, "load_server_metadata", return_value=metadata),
            patch.object(
                oidc_client,
                "fetch_jwk_set",
                return_value={"keys": [key.as_dict(private=False)]},
            ),
        ):
            response = self.client.get("/auth/google/callback?state=expected&code=fake")
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "/auth/totp/verify")
        with self.app.app_context():
            doctor = db.session.get(User, self.doctor_id)
            self.assertEqual(doctor.google_sub, "doctor-google-sub")
            self.assertEqual(AuthSession.query.filter_by(user_id=self.doctor_id).count(), 0)

        verify_page = self.client.get("/auth/totp/verify")
        self.assertEqual(verify_page.status_code, 200)
        csrf = re.search(
            rb'name="csrf_token" value="([^"]+)"', verify_page.data
        ).group(1).decode()
        verified = self.client.post(
            "/auth/totp/verify",
            data={
                "csrf_token": csrf,
                "totp_code": pyotp.TOTP(self.doctor_secret).now(),
            },
        )
        self.assertEqual(verified.status_code, 302)
        self.assertEqual(verified.headers["Location"], "/dashboard")
        with self.app.app_context():
            self.assertEqual(AuthSession.query.filter_by(user_id=self.doctor_id).count(), 1)

    def test_google_totp_challenge_rejects_blocked_user(self):
        with self.app.app_context():
            doctor = db.session.get(User, self.doctor_id)
            doctor.is_active = False
            db.session.commit()
        with self.client.session_transaction() as browser_session:
            browser_session["pending_totp_user_id"] = self.doctor_id
        csrf = self._csrf()
        response = self.client.post(
            "/auth/totp/verify",
            data={
                "csrf_token": csrf,
                "totp_code": pyotp.TOTP(self.doctor_secret).now(),
            },
        )
        self.assertEqual(response.status_code, 403)
        with self.client.session_transaction() as browser_session:
            self.assertNotIn("pending_totp_user_id", browser_session)
        with self.app.app_context():
            self.assertEqual(AuthSession.query.filter_by(user_id=self.doctor_id).count(), 0)
            self.assertEqual(
                AuditLog.query.filter_by(
                    event="login_blocked_user", result="denied", user_id=self.doctor_id
                ).count(),
                1,
            )

    def test_google_login_enforces_must_change_password_redirect(self):
        with self.app.app_context():
            patient = db.session.get(User, self.patient_id)
            patient.must_change_password = True
            doctor = db.session.get(User, self.doctor_id)
            doctor.must_change_password = True
            db.session.commit()

        key = RSAKey.generate_key(2048, {"kid": "google-test-key"})
        signed_token = self._signed_google_token(key)
        oidc_client, metadata = self._authlib_oidc_client()
        fake_google = Mock()
        fake_google.authorize_access_token.side_effect = self._verified_google_token_response(
            oidc_client, signed_token
        )
        with self.client.session_transaction() as browser_session:
            browser_session["google_state"] = "expected"
            browser_session["google_nonce"] = "nonce-value"
            browser_session["google_verifier"] = "code-verifier"
        with (
            patch.object(oauth, "create_client", return_value=fake_google),
            patch.object(oidc_client, "load_server_metadata", return_value=metadata),
            patch.object(
                oidc_client,
                "fetch_jwk_set",
                return_value={"keys": [key.as_dict(private=False)]},
            ),
        ):
            response = self.client.get("/auth/google/callback?state=expected&code=fake")
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "/auth/change-password")
        self.assertEqual(
            self.client.get("/dashboard").headers["Location"],
            "/auth/change-password",
        )

        totp_client = self.app.test_client()
        totp_client.environ_base["wsgi.url_scheme"] = "https"
        with totp_client.session_transaction() as browser_session:
            browser_session["pending_totp_user_id"] = self.doctor_id
        verify_page = totp_client.get("/auth/totp/verify")
        csrf = re.search(
            rb'name="csrf_token" value="([^"]+)"', verify_page.data
        ).group(1).decode()
        verified = totp_client.post(
            "/auth/totp/verify",
            data={
                "csrf_token": csrf,
                "totp_code": pyotp.TOTP(self.doctor_secret).now(),
            },
        )
        self.assertEqual(verified.status_code, 302)
        self.assertEqual(verified.headers["Location"], "/auth/change-password")

    def test_google_callback_rejects_mismatched_existing_google_sub(self):
        with self.app.app_context():
            patient = db.session.get(User, self.patient_id)
            patient.google_sub = "original-google-subject"
            db.session.commit()

        key = RSAKey.generate_key(2048, {"kid": "google-test-key"})
        signed_token = self._signed_google_token(key, sub="different-google-subject")
        oidc_client, metadata = self._authlib_oidc_client()
        fake_google = Mock()
        fake_google.authorize_access_token.side_effect = self._verified_google_token_response(
            oidc_client, signed_token
        )
        with self.client.session_transaction() as browser_session:
            browser_session["google_state"] = "expected"
            browser_session["google_nonce"] = "nonce-value"
            browser_session["google_verifier"] = "code-verifier"
        with (
            patch.object(oauth, "create_client", return_value=fake_google),
            patch.object(oidc_client, "load_server_metadata", return_value=metadata),
            patch.object(
                oidc_client,
                "fetch_jwk_set",
                return_value={"keys": [key.as_dict(private=False)]},
            ),
        ):
            response = self.client.get("/auth/google/callback?state=expected&code=fake")
        self.assertEqual(response.status_code, 403)
        with self.app.app_context():
            patient = db.session.get(User, self.patient_id)
            self.assertEqual(patient.google_sub, "original-google-subject")
            self.assertEqual(AuthSession.query.filter_by(user_id=self.patient_id).count(), 0)

    def test_totp_setup_and_backup_rotation_lock_and_recover_after_expiry(self):
        self._login_as("patient@example.test")
        setup_page = self.client.get("/auth/totp/setup")
        secret = re.search(rb"<code>([A-Z2-7]+)</code>", setup_page.data).group(1).decode()
        csrf = re.search(
            rb'name="csrf_token" value="([^"]+)"', setup_page.data
        ).group(1).decode()

        statuses = []
        for _ in range(5):
            response = self.client.post(
                "/auth/totp/setup",
                data={"csrf_token": csrf, "totp_code": "000000"},
            )
            statuses.append(response.status_code)
        self.assertEqual(statuses, [200, 200, 200, 200, 403])
        self.assertEqual(self.client.get("/auth/totp/setup").status_code, 403)
        with self.app.app_context():
            patient = db.session.get(User, self.patient_id)
            self.assertEqual(patient.failed_logins, 5)
            self.assertFalse(patient.totp_enabled)
            self.assertGreater(patient.locked_until, utcnow().replace(tzinfo=None))

            patient.locked_until = utcnow() - timedelta(seconds=1)
            db.session.commit()

        enabled = self.client.post(
            "/auth/totp/setup",
            data={"csrf_token": csrf, "totp_code": pyotp.TOTP(secret).now()},
        )
        self.assertEqual(enabled.status_code, 302)
        with self.app.app_context():
            patient = db.session.get(User, self.patient_id)
            self.assertTrue(patient.totp_enabled)
            self.assertEqual(patient.failed_logins, 0)
            self.assertIsNone(patient.locked_until)

        rotation_statuses = []
        for _ in range(5):
            response = self.client.post(
                "/auth/totp/setup",
                data={
                    "csrf_token": csrf,
                    "action": "rotate_backup_codes",
                    "totp_code": "000000",
                },
            )
            rotation_statuses.append(response.status_code)
        self.assertEqual(rotation_statuses, [200, 200, 200, 200, 403])
        blocked_valid = self.client.post(
            "/auth/totp/setup",
            data={
                "csrf_token": csrf,
                "action": "rotate_backup_codes",
                "totp_code": pyotp.TOTP(secret).now(),
            },
        )
        self.assertEqual(blocked_valid.status_code, 403)

    def test_totp_disable_locks_after_five_failures_and_allows_retry_after_expiry(self):
        secret = pyotp.random_base32()
        with self.app.app_context():
            patient = db.session.get(User, self.patient_id)
            patient.totp_secret = secret
            patient.totp_enabled = True
            db.session.commit()

        self._login("patient@example.test", totp_code=pyotp.TOTP(secret).now())
        csrf = self._csrf()
        for attempt in range(5):
            response = self.client.post(
                "/auth/totp/disable",
                data={"csrf_token": csrf, "totp_code": "000000"},
            )
            self.assertEqual(response.status_code, 403, f"attempt {attempt + 1}")

        blocked_valid = self.client.post(
            "/auth/totp/disable",
            data={"csrf_token": csrf, "totp_code": pyotp.TOTP(secret).now()},
        )
        self.assertEqual(blocked_valid.status_code, 403)
        with self.app.app_context():
            patient = db.session.get(User, self.patient_id)
            self.assertTrue(patient.totp_enabled)
            self.assertEqual(patient.failed_logins, 5)
            patient.locked_until = utcnow() - timedelta(seconds=1)
            db.session.commit()

        recovered = self.client.post(
            "/auth/totp/disable",
            data={"csrf_token": csrf, "totp_code": pyotp.TOTP(secret).now()},
        )
        self.assertEqual(recovered.status_code, 302)
        with self.app.app_context():
            patient = db.session.get(User, self.patient_id)
            self.assertFalse(patient.totp_enabled)
            self.assertEqual(patient.failed_logins, 0)
            self.assertIsNone(patient.locked_until)

    def test_doctor_prescription_totp_endpoints_lock_and_recover_after_expiry(self):
        self._login("doctor@example.test", totp_code=pyotp.TOTP(self.doctor_secret).now())
        csrf = self._csrf()

        # 2 bad attempts on create, 2 on edit, 1 on cancel -> locks at 5th attempt
        for _ in range(2):
            self.assertEqual(
                self.client.post(
                    "/prescriptions",
                    data={
                        "csrf_token": csrf,
                        "patient_email": "patient@example.test",
                        "medicine": "Dori B",
                        "dosage": "Once",
                        "totp_code": "000000",
                    },
                ).status_code,
                403,
            )
        for _ in range(2):
            self.assertEqual(
                self.client.post(
                    f"/prescriptions/{self.prescription_id}/edit",
                    data={
                        "csrf_token": csrf,
                        "medicine": "Changed",
                        "dosage": "Once",
                        "totp_code": "000000",
                    },
                ).status_code,
                403,
            )
        self.assertEqual(
            self.client.post(
                f"/prescriptions/{self.prescription_id}/cancel",
                data={
                    "csrf_token": csrf,
                    "reason": "Clinical reason",
                    "totp_code": "000000",
                },
            ).status_code,
            403,
        )

        # Even valid TOTP is blocked while locked; login is also blocked
        self.assertEqual(
            self.client.post(
                "/prescriptions",
                data={
                    "csrf_token": csrf,
                    "patient_email": "patient@example.test",
                    "medicine": "Dori B",
                    "dosage": "Once",
                    "totp_code": pyotp.TOTP(self.doctor_secret).now(),
                },
            ).status_code,
            403,
        )
        with self.app.app_context():
            doctor = db.session.get(User, self.doctor_id)
            self.assertEqual(doctor.failed_logins, 5)
            self.assertGreater(doctor.locked_until, utcnow().replace(tzinfo=None))
            doctor.locked_until = utcnow() - timedelta(seconds=1)
            db.session.commit()

        # After lockout expires, valid TOTP works and resets failed_logins
        created = self.client.post(
            "/prescriptions",
            data={
                "csrf_token": csrf,
                "patient_email": "patient@example.test",
                "medicine": "Dori B",
                "dosage": "Once",
                "totp_code": pyotp.TOTP(self.doctor_secret).now(),
            },
        )
        self.assertEqual(created.status_code, 302)
        with self.app.app_context():
            doctor = db.session.get(User, self.doctor_id)
            self.assertEqual(doctor.failed_logins, 0)
            self.assertIsNone(doctor.locked_until)
            self.assertEqual(Prescription.query.count(), 2)

    def test_ip_rate_limit_blocks_excessive_login_register_and_reset_requests(self):
        app = create_app(
            {
                "TESTING": True,
                "SECRET_KEY": "test-key-not-for-production",
                "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
                "TRUSTED_HOSTS": None,
                "RATE_LIMIT_WINDOW_SECONDS": 60,
                "RATE_LIMIT_LOGIN_MAX": 3,
                "RATE_LIMIT_REGISTER_MAX": 2,
                "RATE_LIMIT_RESET_MAX": 2,
            }
        )
        try:
            with app.app_context():
                db.create_all()
            client = app.test_client()
            login_page = client.get("/auth/login")
            csrf = re.search(
                rb'name="csrf_token" value="([^"]+)"', login_page.data
            ).group(1).decode()

            for _ in range(3):
                resp = client.post(
                    "/auth/login",
                    data={
                        "csrf_token": csrf,
                        "identifier": "+998901234567",
                        "password": "WrongPassword!1",
                    },
                    environ_base={"REMOTE_ADDR": "198.51.100.10"},
                )
                self.assertEqual(resp.status_code, 200)
            blocked_login = client.post(
                "/auth/login",
                data={
                    "csrf_token": csrf,
                    "identifier": "+998901234567",
                    "password": "WrongPassword!1",
                },
                environ_base={"REMOTE_ADDR": "198.51.100.10"},
            )
            self.assertEqual(blocked_login.status_code, 429)

            other_ip_login = client.post(
                "/auth/login",
                data={
                    "csrf_token": csrf,
                    "identifier": "+998901234567",
                    "password": "WrongPassword!1",
                },
                environ_base={"REMOTE_ADDR": "198.51.100.11"},
            )
            self.assertEqual(other_ip_login.status_code, 200)

            for _ in range(2):
                resp = client.post(
                    "/auth/register",
                    data={
                        "csrf_token": csrf,
                        "name": "Rate Test",
                        "phone_number": "bad-phone",
                        "password": "SyntheticSecure!2026",
                    },
                    environ_base={"REMOTE_ADDR": "198.51.100.10"},
                )
                self.assertEqual(resp.status_code, 200)
            blocked_register = client.post(
                "/auth/register",
                data={
                    "csrf_token": csrf,
                    "name": "Rate Test",
                    "phone_number": "bad-phone",
                    "password": "SyntheticSecure!2026",
                },
                environ_base={"REMOTE_ADDR": "198.51.100.10"},
            )
            self.assertEqual(blocked_register.status_code, 429)

            for _ in range(2):
                resp = client.post(
                    "/auth/forgot-password",
                    data={"csrf_token": csrf, "identifier": "+998901234567"},
                    environ_base={"REMOTE_ADDR": "198.51.100.10"},
                )
                self.assertEqual(resp.status_code, 302)
            blocked_reset = client.post(
                "/auth/forgot-password",
                data={"csrf_token": csrf, "identifier": "+998901234567"},
                environ_base={"REMOTE_ADDR": "198.51.100.10"},
            )
            self.assertEqual(blocked_reset.status_code, 429)
            with app.app_context():
                self.assertEqual(
                    AuditLog.query.filter_by(
                        event="rate_limit_exceeded", result="denied"
                    ).count(),
                    3,
                )
        finally:
            with app.app_context():
                db.session.remove()
                db.engine.dispose()

    def test_inactive_pending_user_login_attempts_do_not_trigger_lockout(self):
        csrf = self._csrf()
        created = self.client.post(
            "/auth/register",
            data={
                "csrf_token": csrf,
                "name": "Pending Doctor",
                "phone_number": "+998 90 777 88 99",
                "password": "SyntheticSecure!2026",
                "role": "doctor",
            },
        )
        self.assertEqual(created.status_code, 302)

        for idx in range(6):
            attempt = self._login(
                "+998907778899",
                password="SyntheticSecure!2026" if idx % 2 == 0 else "WrongPass!1",
                role="doctor",
            )
            self.assertEqual(attempt.status_code, 200)
            self.assertIn(b"Kirish amalga oshmadi", attempt.data)

        with self.app.app_context():
            pending = User.query.filter_by(phone_number="+998907778899").one()
            pending_id = pending.id
            self.assertFalse(pending.is_active)
            self.assertEqual(pending.failed_logins, 0)
            self.assertIsNone(pending.locked_until)

        self._login_as("admin@example.test")
        approved = self.client.post(
            f"/admin/users/{pending_id}/approve-role",
            data={"csrf_token": self._csrf()},
        )
        self.assertEqual(approved.status_code, 302)

        logged_in = self._login(
            "+998907778899",
            password="SyntheticSecure!2026",
            role="doctor",
        )
        self.assertEqual(logged_in.status_code, 302)
        self.assertEqual(logged_in.headers["Location"], "/dashboard")

    def test_password_reset_clears_lockout_and_must_change_password(self):
        raw_token = "reset-clears-lockout-token"
        with self.app.app_context():
            patient = db.session.get(User, self.patient_id)
            patient.failed_logins = 5
            patient.locked_until = utcnow() + timedelta(minutes=15)
            patient.must_change_password = True
            db.session.add(
                PasswordReset(
                    user_id=self.patient_id,
                    token_hash=token_digest(raw_token),
                    expires_at=utcnow() + timedelta(minutes=15),
                )
            )
            db.session.commit()

        page = self.client.get(f"/auth/reset-password/{raw_token}")
        self.assertEqual(page.status_code, 200)
        csrf = re.search(rb'name="csrf_token" value="([^"]+)"', page.data).group(1).decode()
        reset_resp = self.client.post(
            f"/auth/reset-password/{raw_token}",
            data={"csrf_token": csrf, "password": "RecoveredPassword!2026"},
        )
        self.assertEqual(reset_resp.status_code, 302)

        with self.app.app_context():
            patient = db.session.get(User, self.patient_id)
            self.assertEqual(patient.failed_logins, 0)
            self.assertIsNone(patient.locked_until)
            self.assertFalse(patient.must_change_password)

        logged_in = self._login("patient@example.test", password="RecoveredPassword!2026")
        self.assertEqual(logged_in.status_code, 302)
        self.assertEqual(logged_in.headers["Location"], "/dashboard")

    def test_backup_totp_code_is_consumed_after_use(self):
        backup_code = "A1B2C3D4E5"
        with self.app.app_context(), self.app.test_request_context("/auth/login"):
            doctor = db.session.get(User, self.doctor_id)
            db.session.add(
                BackupCode(
                    user_id=doctor.id,
                    code_hash=hash_password(backup_code),
                )
            )
            db.session.commit()
            self.assertTrue(verify_totp(doctor, backup_code))
            db.session.commit()
            self.assertFalse(verify_totp(doctor, backup_code))

    def test_backup_totp_code_is_consumed_once_under_concurrency(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            database_path = Path(
                temporary_directory, "backup-code-race.db"
            ).as_posix()
            app = create_app(
                {
                    "TESTING": True,
                    "SECRET_KEY": "test-key-not-for-production",
                    "SQLALCHEMY_DATABASE_URI": f"sqlite:///{database_path}",
                    "SQLALCHEMY_ENGINE_OPTIONS": {
                        "connect_args": {"timeout": 15},
                    },
                    "TRUSTED_HOSTS": None,
                }
            )
            with app.app_context():
                db.create_all()
                user = User(
                    name="Synthetic backup user",
                    email="backup-race@example.test",
                    role="patient",
                )
                db.session.add(user)
                db.session.flush()
                user_id = user.id
                db.session.add(
                    BackupCode(user_id=user_id, code_hash="synthetic-hash")
                )
                db.session.commit()

            barrier = Barrier(2)

            def verify_synthetic_hash(stored_hash, provided_code):
                self.assertEqual(stored_hash, "synthetic-hash")
                self.assertEqual(provided_code, "SYNTHETIC1234")
                barrier.wait(timeout=10)
                return True

            def attempt_backup_code(_):
                with app.app_context(), app.test_request_context("/auth/login"):
                    user = db.session.get(User, user_id)
                    accepted = security.verify_totp(user, "SYNTHETIC1234")
                    if accepted:
                        db.session.commit()
                    return accepted

            try:
                with patch.object(
                    security,
                    "password_hasher",
                    SimpleNamespace(verify=verify_synthetic_hash),
                ):
                    with ThreadPoolExecutor(max_workers=2) as executor:
                        results = list(executor.map(attempt_backup_code, range(2)))
                self.assertCountEqual(results, [True, False])
                with app.app_context():
                    self.assertEqual(
                        BackupCode.query.filter_by(
                            user_id=user_id, used_at=None
                        ).count(),
                        0,
                    )
            finally:
                with app.app_context():
                    db.session.remove()
                    db.engine.dispose()

    def test_login_ignores_external_next_redirect(self):
        response = self.client.post(
            "/auth/login?next=https%3A%2F%2Fexample.invalid",
            data={
                "csrf_token": self._csrf(),
                "email": "patient@example.test",
                "password": "GoodPassword!42",
                "totp_code": "",
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "/dashboard")

    def test_totp_verifier_rejects_invalid_codes(self):
        with self.app.app_context():
            doctor = User.query.filter_by(email="doctor@example.test").one()
            self.assertFalse(pyotp.TOTP(doctor.totp_secret).verify("000000"))

    def test_normalize_database_url_maps_postgres_schemes_to_psycopg(self):
        self.assertEqual(
            _normalize_database_url("postgres://user:pass@host/db?sslmode=require"),
            "postgresql+psycopg://user:pass@host/db?sslmode=require",
        )
        self.assertEqual(
            _normalize_database_url("postgresql://user:pass@host/db"),
            "postgresql+psycopg://user:pass@host/db",
        )
        self.assertEqual(
            _normalize_database_url("postgresql+psycopg://user:pass@host/db"),
            "postgresql+psycopg://user:pass@host/db",
        )
        self.assertEqual(
            _normalize_database_url("sqlite:///pharmacy.db"),
            "sqlite:///pharmacy.db",
        )

    def test_vercel_environment_sets_https_origin_trusted_hosts_and_secure_cookie(self):
        env_overrides = {
            "VERCEL": "1",
            "VERCEL_URL": "dorixona-preview.vercel.app",
            "VERCEL_PROJECT_PRODUCTION_URL": "dorixona.vercel.app",
            "SECRET_KEY": "test-key-not-for-production",
        }
        with (
            patch("app.load_dotenv"),
            patch.dict(os.environ, env_overrides, clear=False),
        ):
            for key in ("COOKIE_SECURE", "PUBLIC_ORIGIN", "TRUSTED_HOSTS"):
                os.environ.pop(key, None)
            app = create_app(
                {
                    "TESTING": True,
                    "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
                }
            )
        try:
            self.assertEqual(app.config["PUBLIC_ORIGIN"], "https://dorixona.vercel.app")
            self.assertTrue(app.config["COOKIE_SECURE"])
            self.assertTrue(app.config["SESSION_COOKIE_SECURE"])
            self.assertIn("dorixona.vercel.app", app.config["TRUSTED_HOSTS"])
            self.assertIn("dorixona-preview.vercel.app", app.config["TRUSTED_HOSTS"])
            client = app.test_client()
            self.assertEqual(
                client.get("/", headers={"Host": "dorixona.vercel.app"}).status_code,
                200,
            )
            self.assertEqual(
                client.get("/", headers={"Host": "attacker.example"}).status_code,
                400,
            )
        finally:
            with app.app_context():
                db.session.remove()
                db.engine.dispose()


if __name__ == "__main__":
    unittest.main()
