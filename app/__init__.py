import os
import re
import secrets
import sqlite3
from contextlib import closing
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

import click
from authlib.integrations.flask_client import OAuth
from dotenv import load_dotenv
from flask import Flask, render_template
from sqlalchemy import column, inspect, literal, select, table, text
from sqlalchemy.exc import IntegrityError
from werkzeug.exceptions import SecurityError

from .models import (
    AuditLog,
    AuthSession,
    BackupCode,
    Prescription,
    PrescriptionDispense,
    Role,
    TwoFactor,
    User,
    UserRole,
    db,
    utcnow,
)
from .security import (
    assign_domain_role,
    generate_temporary_password,
    hash_password,
    install_request_security,
    normalize_uz_phone,
    revoke_auth_session,
    validate_password,
)

oauth = OAuth()
_USER_LOOKUP_TABLE = table(
    "user",
    column("id"),
    column("phone_number"),
    column("is_platform_admin"),
)


def _normalize_database_url(database_url):
    """Ensure Postgres URLs use the psycopg v3 SQLAlchemy driver."""
    if database_url.startswith("postgres://"):
        return "postgresql+psycopg://" + database_url[len("postgres://") :]
    if database_url.startswith("postgresql://"):
        return "postgresql+psycopg://" + database_url[len("postgresql://") :]
    return database_url


def _seed_domain_roles():
    """Ensure the three fixed clinical domain roles exist."""
    role_descriptions = {
        "patient": "Bemor: faqat o‘z retseptlarini ko‘rish.",
        "doctor": "Shifokor: biriktirilgan bemorlar uchun retsept yozish.",
        "pharmacist": "Farmatsevt: retseptni bir marta berilgan deb belgilash.",
    }
    for role_name, description in role_descriptions.items():
        if Role.query.filter_by(name=role_name).first() is None:
            db.session.add(Role(name=role_name, description=description))
    db.session.flush()


def create_app(test_config=None):
    load_dotenv()
    app = Flask(__name__, instance_relative_config=True)
    is_vercel = os.environ.get("VERCEL") == "1"
    vercel_host = (
        os.environ.get("VERCEL_PROJECT_PRODUCTION_URL")
        or os.environ.get("VERCEL_URL")
        or ""
    ).strip()
    default_public_origin = (
        f"https://{vercel_host}" if is_vercel and vercel_host else "http://localhost:5000"
    )
    if "TRUSTED_HOSTS" in os.environ:
        default_trusted_hosts = [
            host.strip()
            for host in os.environ.get("TRUSTED_HOSTS", "").split(",")
            if host.strip()
        ]
    elif is_vercel:
        vercel_hosts = [
            os.environ.get("VERCEL_URL", "").strip(),
            os.environ.get("VERCEL_PROJECT_PRODUCTION_URL", "").strip(),
            os.environ.get("VERCEL_BRANCH_URL", "").strip(),
        ]
        default_trusted_hosts = list(dict.fromkeys(h for h in vercel_hosts if h)) or [
            "localhost",
            "127.0.0.1",
        ]
    else:
        default_trusted_hosts = ["localhost", "127.0.0.1"]
    default_cookie_secure = (
        os.environ.get("COOKIE_SECURE", "true" if is_vercel else "false").lower()
        == "true"
    )
    default_database_url = _normalize_database_url(
        os.environ.get(
            "DATABASE_URL", "sqlite:///" + os.path.join(app.instance_path, "pharmacy.db")
        )
    )
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("SECRET_KEY"),
        PUBLIC_ORIGIN=os.environ.get("PUBLIC_ORIGIN", default_public_origin).rstrip("/"),
        TRUSTED_HOSTS=default_trusted_hosts,
        SQLALCHEMY_DATABASE_URI=default_database_url,
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        COOKIE_SECURE=default_cookie_secure,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SECURE=default_cookie_secure,
        SESSION_COOKIE_SAMESITE="Lax",
        GOOGLE_CLIENT_ID=os.environ.get("GOOGLE_CLIENT_ID", ""),
        GOOGLE_CLIENT_SECRET=os.environ.get("GOOGLE_CLIENT_SECRET", ""),
        GOOGLE_REDIRECT_URI=os.environ.get(
            "GOOGLE_REDIRECT_URI", "http://localhost:5000/auth/google/callback"
        ),
        GOOGLE_HOSTED_DOMAIN=os.environ.get("GOOGLE_HOSTED_DOMAIN", ""),
        SMTP_HOST=os.environ.get("SMTP_HOST", ""),
        SMTP_PORT=int(os.environ.get("SMTP_PORT", "587")),
        SMTP_USERNAME=os.environ.get("SMTP_USERNAME", ""),
        SMTP_PASSWORD=os.environ.get("SMTP_PASSWORD", ""),
        MAIL_FROM=os.environ.get("MAIL_FROM", ""),
        ADMIN_EMAIL=os.environ.get("ADMIN_EMAIL", "").strip().lower(),
        ADMIN_PASSWORD=os.environ.get("ADMIN_PASSWORD", ""),
        MAX_CONTENT_LENGTH=1024 * 1024,
        RATE_LIMIT_WINDOW_SECONDS=int(os.environ.get("RATE_LIMIT_WINDOW_SECONDS", "60")),
        RATE_LIMIT_LOGIN_MAX=int(os.environ.get("RATE_LIMIT_LOGIN_MAX", "20")),
        RATE_LIMIT_REGISTER_MAX=int(os.environ.get("RATE_LIMIT_REGISTER_MAX", "10")),
        RATE_LIMIT_RESET_MAX=int(os.environ.get("RATE_LIMIT_RESET_MAX", "10")),
    )
    if test_config:
        app.config.update(test_config)
    app.config["SQLALCHEMY_DATABASE_URI"] = _normalize_database_url(
        app.config["SQLALCHEMY_DATABASE_URI"]
    )
    if not app.config["SECRET_KEY"] or app.config["SECRET_KEY"] == "replace-with-a-long-random-secret":
        raise RuntimeError("Set a unique SECRET_KEY in .env or the process environment.")
    public_origin = urlsplit(app.config["PUBLIC_ORIGIN"])
    if (
        public_origin.scheme not in {"http", "https"}
        or not public_origin.netloc
        or public_origin.username
        or public_origin.password
        or public_origin.path not in {"", "/"}
        or public_origin.query
        or public_origin.fragment
        or (
            public_origin.scheme != "https"
            and public_origin.hostname not in {"localhost", "127.0.0.1", "::1"}
        )
    ):
        raise RuntimeError("PUBLIC_ORIGIN must be an HTTPS origin (HTTP is allowed for localhost).")
    app.config["SESSION_COOKIE_SECURE"] = app.config["COOKIE_SECURE"]
    os.makedirs(app.instance_path, exist_ok=True)

    db.init_app(app)
    with app.app_context():
        if not app.testing and db.engine.dialect.name != "sqlite":
            db.create_all()
            _seed_domain_roles()
            db.session.commit()
        _migrate_prescription_cancellations()
    oauth.init_app(app)
    if app.config["GOOGLE_CLIENT_ID"] and app.config["GOOGLE_CLIENT_SECRET"]:
        oauth.register(
            name="google",
            client_id=app.config["GOOGLE_CLIENT_ID"],
            client_secret=app.config["GOOGLE_CLIENT_SECRET"],
            server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
            client_kwargs={"scope": "openid email profile"},
        )

    install_request_security(app)
    from .routes import auth_bp, main_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(main_bp)

    @app.errorhandler(403)
    def forbidden(error):
        return render_template("error.html", code=403, message=getattr(error, "description", "Ruxsat yo‘q.")), 403

    @app.errorhandler(400)
    def bad_request(error):
        if isinstance(error, SecurityError):
            return "Bad Request", 400
        return render_template("error.html", code=400, message=getattr(error, "description", "Noto‘g‘ri so‘rov.")), 400

    @app.errorhandler(429)
    def too_many_requests(error):
        return (
            render_template(
                "error.html",
                code=429,
                message=getattr(
                    error,
                    "description",
                    "Juda ko‘p so‘rov yuborildi. Birozdan keyin urinib ko‘ring.",
                ),
            ),
            429,
        )

    @app.cli.command("init-db")
    def init_db_command():
        """Create tables and optionally bootstrap an administrator from environment settings."""
        import click

        if db.engine.dialect.name == "sqlite":
            _migrate_phone_auth()
        db.create_all()
        _migrate_admin_bootstrap()
        _migrate_legacy_platform_admins()
        _migrate_prescription_cancellations()
        _backfill_prescription_dispenses()
        email = app.config["ADMIN_EMAIL"]
        password = app.config["ADMIN_PASSWORD"]
        if email and password and validate_password(password):
            raise click.ClickException("ADMIN_PASSWORD must satisfy the application's password policy.")
        if email and password and not User.query.filter_by(email=email).first():
            admin = User(
                name="Administrator",
                email=email,
                password_hash=hash_password(password),
                role="patient",
                is_platform_admin=True,
                email_verified=True,
                must_change_password=True,
            )
            db.session.add(admin)
            db.session.flush()
            assign_domain_role(admin, "patient")
            db.session.commit()
        print("Database initialized.")

    @app.cli.command("bootstrap-admin")
    @click.option("--phone", required=True, help="Administrator phone in +998 format.")
    def bootstrap_admin_command(phone):
        """Create a phone-only platform administrator without changing existing users."""
        import click

        normalized_phone = normalize_uz_phone(phone)
        if not normalized_phone:
            raise click.ClickException(
                "Phone must use Uzbekistan format, for example +998 90 123 45 67."
            )
        _require_admin_bootstrap_schema(click)
        existing_phone = db.session.execute(
            select(literal(1))
            .select_from(_USER_LOOKUP_TABLE)
            .where(_USER_LOOKUP_TABLE.c.phone_number == normalized_phone)
            .limit(1)
        ).first()
        if existing_phone:
            raise click.ClickException(
                "That phone already belongs to an account; no account was changed."
            )
        existing_admin = db.session.execute(
            select(literal(1))
            .select_from(_USER_LOOKUP_TABLE)
            .where(_USER_LOOKUP_TABLE.c.is_platform_admin.is_(True))
            .limit(1)
        ).first()
        if existing_admin:
            raise click.ClickException(
                "A platform administrator already exists; use recover-admin instead."
            )

        db.session.rollback()
        backup_path = _create_admin_database_backup(app, click)
        _migrate_admin_bootstrap()
        temporary_password = generate_temporary_password()
        admin = User(
            name="Administrator",
            phone_number=normalized_phone,
            password_hash=hash_password(temporary_password),
            role="patient",
            is_platform_admin=True,
            is_active=True,
            must_change_password=True,
        )
        try:
            db.session.add(admin)
            db.session.flush()
            assign_domain_role(admin, "patient")
            db.session.add(
                AuditLog(
                    user_id=admin.id,
                    ip_address="local-cli",
                    event="admin_bootstrap_created",
                    result="success",
                    details="phone_only_bootstrap",
                )
            )
            db.session.commit()
        except IntegrityError as error:
            db.session.rollback()
            raise click.ClickException(
                "Administrator creation conflicted with an existing database record."
            ) from error

        click.echo("Administrator account created.")
        click.echo(f"Phone: {normalized_phone}")
        click.echo(f"Temporary password (shown once): {temporary_password}")
        click.echo("First login role: Bemor")
        click.echo("Change the temporary password, then complete TOTP setup before admin access.")
        if backup_path:
            click.echo(f"Database backup: {backup_path}")
        else:
            click.echo("Database backup skipped (not a file-backed SQLite database).")

    @app.cli.command("recover-admin")
    @click.option("--phone", required=True, help="Phone linked to the platform administrator.")
    @click.option(
        "--reset-totp",
        is_flag=True,
        help="Reset TOTP only when the authenticator and all backup codes are lost.",
    )
    @click.option(
        "--confirm",
        is_flag=True,
        help="Confirm the local administrator recovery operation.",
    )
    def recover_admin_command(phone, reset_totp, confirm):
        """Rotate an administrator password; optionally restart TOTP enrollment."""
        import click

        if not confirm:
            raise click.ClickException(
                "Recovery changes credentials; rerun with --confirm after verifying the phone."
            )
        normalized_phone = normalize_uz_phone(phone)
        if not normalized_phone:
            raise click.ClickException(
                "Phone must use Uzbekistan format, for example +998 90 123 45 67."
            )
        _require_admin_bootstrap_schema(click)
        existing_admin = db.session.execute(
            select(_USER_LOOKUP_TABLE.c.id)
            .select_from(_USER_LOOKUP_TABLE)
            .where(
                _USER_LOOKUP_TABLE.c.phone_number == normalized_phone,
                _USER_LOOKUP_TABLE.c.is_platform_admin.is_(True),
            )
            .limit(1)
        ).first()
        if not existing_admin:
            raise click.ClickException(
                "No platform administrator is linked to that phone; no account was changed."
            )
        db.session.rollback()
        backup_path = _create_admin_database_backup(app, click)
        _migrate_admin_bootstrap()
        admin = User.query.filter_by(
            phone_number=normalized_phone,
            is_platform_admin=True,
        ).first()
        temporary_password = generate_temporary_password()
        now = utcnow()
        admin.password_hash = hash_password(temporary_password)
        admin.must_change_password = True
        AuthSession.query.filter_by(user_id=admin.id, revoked_at=None).update(
            {AuthSession.revoked_at: now},
            synchronize_session=False,
        )
        if reset_totp:
            admin.totp_secret = None
            admin.totp_enabled = False
            BackupCode.query.filter_by(user_id=admin.id).delete(
                synchronize_session=False
            )
        db.session.add(
            AuditLog(
                user_id=admin.id,
                ip_address="local-cli",
                event="admin_recovery",
                result="success",
                details=f"totp_reset={str(reset_totp).lower()}",
            )
        )
        db.session.commit()

        click.echo("Administrator recovery completed.")
        click.echo(f"Phone: {normalized_phone}")
        click.echo(f"Temporary password (shown once): {temporary_password}")
        if reset_totp:
            click.echo("After password rotation, complete TOTP setup before using admin pages.")
        else:
            click.echo("Use the existing TOTP authenticator or an unused backup code at login.")
        if backup_path:
            click.echo(f"Database backup: {backup_path}")
        else:
            click.echo("Database backup skipped (not a file-backed SQLite database).")

    @app.cli.command("create-tables")
    def create_tables_command():
        """Create database tables without initializing admin accounts."""
        if db.engine.dialect.name == "sqlite":
            _migrate_phone_auth()
        db.create_all()
        _migrate_legacy_platform_admins()
        _migrate_prescription_cancellations()
        _backfill_prescription_dispenses()
        print("Database tables created.")

    @app.cli.command("migrate-admin-security")
    def migrate_admin_security_command():
        """Add the forced-password-change flag after a verified SQLite backup."""
        _require_admin_bootstrap_schema(click)
        columns = {
            column["name"] for column in inspect(db.engine).get_columns("user")
        }
        if "must_change_password" in columns:
            click.echo("Administrator password-rotation schema is already current.")
            return
        backup_path = _create_admin_database_backup(app, click)
        _migrate_admin_bootstrap()
        click.echo("Administrator password-rotation schema migrated.")
        if backup_path:
            click.echo(f"Database backup: {backup_path}")
        else:
            click.echo("Database backup skipped (not a file-backed SQLite database).")

    @app.cli.command("migrate-phone-auth")
    def migrate_phone_auth_command():
        """Safely migrate an existing SQLite user table for phone authentication."""
        import click

        try:
            migrated = _migrate_phone_auth()
        except RuntimeError as error:
            raise click.ClickException(str(error)) from error
        if migrated:
            print("Phone authentication schema migrated.")
        else:
            print("Phone authentication schema is already current.")

    return app


def _require_admin_bootstrap_schema(click_module):
    inspector = inspect(db.engine)
    tables = set(inspector.get_table_names())
    required_tables = {
        "user",
        "role",
        "user_roles",
        "two_factor",
        "backup_code",
        "auth_session",
        "audit_log",
    }
    missing_tables = sorted(required_tables - tables)
    if missing_tables:
        raise click_module.ClickException(
            "Database schema is incomplete; run the documented database initialization "
            "after making a backup."
        )
    columns = {column["name"] for column in inspector.get_columns("user")}
    required_columns = {
        "id",
        "phone_number",
        "password_hash",
        "role",
        "is_platform_admin",
        "is_active",
    }
    missing_columns = sorted(required_columns - columns)
    if missing_columns:
        raise click_module.ClickException(
            "Database schema is not ready for phone-only administrator bootstrap; "
            "no data was changed."
        )


def _create_admin_database_backup(app, click_module):
    if db.engine.dialect.name != "sqlite":
        return None
    database_name = db.engine.url.database
    if database_name == ":memory:" and app.testing:
        return None
    if not database_name or database_name == ":memory:":
        raise click_module.ClickException(
            "A file-backed SQLite database is required for administrator changes."
        )
    database_path = Path(database_name)
    if not database_path.is_absolute():
        database_path = database_path.resolve()
    if not database_path.is_file():
        raise click_module.ClickException(
            f"Database file was not found: {database_path}"
        )

    backup_directory = Path(app.instance_path)
    backup_directory.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    backup_path = backup_directory / (
        f"pharmacy_pre_admin_change_{timestamp}_{secrets.token_hex(3)}.db"
    )
    try:
        with closing(sqlite3.connect(str(database_path), timeout=10)) as source:
            integrity = source.execute("PRAGMA integrity_check").fetchone()
            if not integrity or integrity[0] != "ok":
                raise click_module.ClickException(
                    "Database integrity check failed; no administrator changes were made."
                )
            table_names = {
                row[0]
                for row in source.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }
            tables_to_check = [
                table for table in ("user", "prescription") if table in table_names
            ]
            original_counts = {
                table: source.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()[0]
                for table in tables_to_check
            }
            with closing(sqlite3.connect(str(backup_path), timeout=10)) as destination:
                source.backup(destination)
                destination.commit()
                backup_integrity = destination.execute(
                    "PRAGMA integrity_check"
                ).fetchone()
                if not backup_integrity or backup_integrity[0] != "ok":
                    raise click_module.ClickException(
                        "Database backup verification failed; no administrator changes were made."
                    )
                backup_counts = {
                    table: destination.execute(
                        f'SELECT COUNT(*) FROM "{table}"'
                    ).fetchone()[0]
                    for table in tables_to_check
                }
    except sqlite3.Error as error:
        raise click_module.ClickException(
            f"Could not create or verify the database backup: {error}"
        ) from error
    if backup_counts != original_counts:
        raise click_module.ClickException(
            "Backup row counts do not match the live database; no administrator changes were made."
        )
    return str(backup_path)


def _migrate_admin_bootstrap():
    if "user" not in inspect(db.engine).get_table_names():
        raise RuntimeError("Cannot add password-rotation state: user table is missing.")
    columns = {column["name"] for column in inspect(db.engine).get_columns("user")}
    if "must_change_password" not in columns:
        with db.engine.begin() as connection:
            connection.execute(
                text(
                    "ALTER TABLE user ADD COLUMN "
                    "must_change_password BOOLEAN NOT NULL DEFAULT FALSE"
                )
            )


def _migrate_phone_auth():
    if db.engine.dialect.name != "sqlite":
        raise RuntimeError(
            "Phone authentication migration currently supports SQLite only."
        )

    connection = db.engine.raw_connection()
    cursor = connection.cursor()
    try:
        cursor.execute("PRAGMA foreign_keys=OFF")
        cursor.execute("BEGIN IMMEDIATE")
        table_row = cursor.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='user'"
        ).fetchone()
        if table_row is None:
            connection.rollback()
            cursor.execute("PRAGMA foreign_keys=ON")
            return False

        original_sql = table_row[0]
        table_info = cursor.execute("PRAGMA table_info(user)").fetchall()
        columns = {row[1]: row for row in table_info}
        email_column = columns.get("email")
        if email_column is None:
            raise RuntimeError("Cannot migrate phone authentication: user.email is missing.")

        missing_columns = [
            name
            for name in (
                "phone_number",
                "recovery_email",
                "requested_role",
                "must_change_password",
            )
            if name not in columns
        ]
        email_is_required = bool(email_column[3])
        totp_enabled_column = columns.get("totp_enabled")
        totp_enabled_needs_default = bool(
            totp_enabled_column
            and totp_enabled_column[3]
            and totp_enabled_column[4] is None
        )
        needs_rebuild = (
            email_is_required
            or bool(missing_columns)
            or totp_enabled_needs_default
        )
        changed = needs_rebuild
        if needs_rebuild:
            schema_sql = [
                row[0]
                for row in cursor.execute(
                    "SELECT sql FROM sqlite_master WHERE "
                    "(type='index' OR type='trigger') "
                    "AND tbl_name='user' AND sql IS NOT NULL"
                ).fetchall()
            ]
            migrated_sql = re.sub(
                r"(?i)^CREATE TABLE\s+(?:IF NOT EXISTS\s+)?"
                r"(?:\"user\"|`user`|\[user\]|user)\s*\(",
                "CREATE TABLE user_phone_auth_migration (",
                original_sql,
                count=1,
            )
            if migrated_sql == original_sql:
                raise RuntimeError(
                    "Cannot migrate phone authentication: unexpected user table definition."
                )
            if totp_enabled_needs_default:
                declared_type = re.escape(totp_enabled_column[2])
                migrated_sql, replacements = re.subn(
                    r"(?i)([\"`\[]?totp_enabled[\"`\]]?\s+"
                    + declared_type
                    + r"\s+NOT\s+NULL)(?!\s+DEFAULT\b)",
                    r"\1 DEFAULT 0",
                    migrated_sql,
                    count=1,
                )
                if replacements != 1:
                    raise RuntimeError(
                        "Cannot safely add a default for the legacy TOTP flag."
                    )
            if email_is_required:
                migrated_sql, replacements = re.subn(
                    r"(?i)(\bemail\s+VARCHAR\(254\))\s+NOT NULL",
                    r"\1",
                    migrated_sql,
                    count=1,
                )
                if replacements != 1:
                    raise RuntimeError(
                        "Cannot safely make user.email optional in the current SQLite schema."
                    )

            if missing_columns:
                new_column_sql = {
                    "phone_number": "phone_number VARCHAR(16)",
                    "recovery_email": "recovery_email VARCHAR(254)",
                    "requested_role": "requested_role VARCHAR(20)",
                    "must_change_password": (
                        "must_change_password BOOLEAN NOT NULL DEFAULT FALSE"
                    ),
                }
                additions = ",\n\t".join(
                    new_column_sql[name] for name in missing_columns
                )
                migrated_sql, replacements = re.subn(
                    r"(?i),\s*(PRIMARY KEY\s*\()",
                    f",\n\t{additions},\n\t\\1",
                    migrated_sql,
                    count=1,
                )
                if replacements != 1:
                    raise RuntimeError(
                        "Cannot safely add phone authentication columns to the user table."
                    )

            old_column_names = [row[1] for row in table_info]
            quoted_columns = ", ".join(
                '"' + name.replace('"', '""') + '"' for name in old_column_names
            )
            old_count = cursor.execute("SELECT COUNT(*) FROM user").fetchone()[0]
            cursor.execute(migrated_sql)
            cursor.execute(
                f"INSERT INTO user_phone_auth_migration ({quoted_columns}) "
                f"SELECT {quoted_columns} FROM user"
            )
            copied_count = cursor.execute(
                "SELECT COUNT(*) FROM user_phone_auth_migration"
            ).fetchone()[0]
            if copied_count != old_count:
                raise RuntimeError(
                    "Phone authentication migration did not preserve all user rows."
                )
            cursor.execute("DROP TABLE user")
            cursor.execute("ALTER TABLE user_phone_auth_migration RENAME TO user")
            for statement in schema_sql:
                cursor.execute(statement)

        phone_index = cursor.execute("PRAGMA index_list(user)").fetchall()
        existing_phone_index = next(
            (row for row in phone_index if row[1] == "ix_user_phone_number"),
            None,
        )
        if existing_phone_index and not existing_phone_index[2]:
            raise RuntimeError(
                "Cannot safely migrate phone authentication: "
                "ix_user_phone_number is not unique."
            )
        if existing_phone_index is None:
            changed = True
        cursor.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS ix_user_phone_number "
            "ON user (phone_number)"
        )
        changed = _migrate_legacy_totp_rows(cursor, columns) or changed
        violation = cursor.execute("PRAGMA foreign_key_check").fetchone()
        if violation:
            raise RuntimeError(
                "Phone authentication migration found an invalid foreign-key reference; "
                "the database was not changed."
            )
        connection.commit()
        cursor.execute("PRAGMA foreign_keys=ON")
        return changed
    except Exception:
        connection.rollback()
        cursor.execute("PRAGMA foreign_keys=ON")
        raise
    finally:
        cursor.close()
        connection.close()


def _migrate_legacy_totp_rows(cursor, user_columns):
    if not {"totp_secret", "totp_enabled"}.issubset(user_columns):
        return False

    legacy_rows = cursor.execute(
        "SELECT id, totp_secret, totp_enabled FROM user"
    ).fetchall()
    legacy_rows = [
        row for row in legacy_rows if row[1] or bool(row[2])
    ]
    if not legacy_rows:
        return False

    factor_table = cursor.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='two_factor'"
    ).fetchone()
    if factor_table is None:
        raise RuntimeError(
            "Cannot migrate legacy TOTP data: the two_factor table is missing."
        )
    factor_columns = {
        row[1] for row in cursor.execute("PRAGMA table_info(two_factor)").fetchall()
    }
    if not {"user_id", "secret", "enabled"}.issubset(factor_columns):
        raise RuntimeError(
            "Cannot safely migrate legacy TOTP data into the current schema."
        )

    changed = False
    for user_id, secret, enabled in legacy_rows:
        enabled = bool(enabled)
        if enabled and not secret:
            raise RuntimeError(
                "Cannot migrate an enabled legacy TOTP account without its secret."
            )
        existing = cursor.execute(
            "SELECT secret, enabled FROM two_factor WHERE user_id = ?",
            (user_id,),
        ).fetchone()
        if existing is None:
            factor_names = ["user_id", "secret", "enabled"]
            values = [user_id, secret, int(enabled)]
            if "created_at" in factor_columns:
                factor_names.append("created_at")
                values.append(None)
            quoted_names = ", ".join(
                '"' + name.replace('"', '""') + '"' for name in factor_names
            )
            placeholders = ", ".join(
                "CURRENT_TIMESTAMP" if value is None else "?"
                for value in values
            )
            parameters = [value for value in values if value is not None]
            cursor.execute(
                f"INSERT INTO two_factor ({quoted_names}) VALUES ({placeholders})",
                parameters,
            )
            changed = True
            continue

        existing_secret, existing_enabled = existing
        if enabled and not existing_enabled:
            if existing_secret and secret and existing_secret != secret:
                raise RuntimeError(
                    "Conflicting legacy TOTP data was found; the database was not changed."
                )
            if not existing_secret and not secret:
                raise RuntimeError(
                    "Cannot migrate an enabled legacy TOTP account without its secret."
                )
            cursor.execute(
                "UPDATE two_factor SET secret = COALESCE(secret, ?), enabled = 1 "
                "WHERE user_id = ?",
                (secret, user_id),
            )
            changed = True
        elif secret and not existing_secret:
            cursor.execute(
                "UPDATE two_factor SET secret = ? WHERE user_id = ?",
                (secret, user_id),
            )
            changed = True
    return changed


def _migrate_prescription_cancellations():
    inspector = inspect(db.engine)
    if "prescription" not in inspector.get_table_names():
        return
    columns = {column["name"] for column in inspector.get_columns("prescription")}
    if "cancelled_at" not in columns:
        timestamp_type = (
            "DATETIME" if db.engine.dialect.name == "sqlite" else "TIMESTAMP"
        )
        db.session.execute(
            text(
                f"ALTER TABLE prescription ADD COLUMN cancelled_at {timestamp_type}"
            )
        )
    if "cancellation_reason" not in columns:
        db.session.execute(
            text(
                "ALTER TABLE prescription ADD COLUMN "
                "cancellation_reason VARCHAR(500) NOT NULL DEFAULT ''"
            )
        )
    db.session.commit()


def _migrate_legacy_platform_admins():
    if db.engine.dialect.name != "sqlite":
        _seed_domain_roles()
        db.session.commit()
        return
    inspector = inspect(db.engine)
    if "user" not in inspector.get_table_names():
        return
    columns = {column["name"] for column in inspector.get_columns("user")}
    if "is_platform_admin" not in columns:
        db.session.execute(
            text(
                "ALTER TABLE user ADD COLUMN "
                "is_platform_admin BOOLEAN NOT NULL DEFAULT FALSE"
            )
        )
    db.session.execute(
        text(
            "UPDATE user SET is_platform_admin = TRUE, role = 'patient' "
            "WHERE role = 'admin'"
        )
    )
    _seed_domain_roles()
    role_ids = {role.name: role.id for role in Role.query.all()}
    user_rows = db.session.execute(text("SELECT id, role FROM user")).all()
    for user_row in user_rows:
        if user_row.role not in role_ids:
            raise RuntimeError(
                f"Cannot migrate unsupported role for user id {user_row.id}."
            )
        role_name = user_row.role
        assignment = UserRole.query.filter_by(user_id=user_row.id).first()
        if assignment is None:
            db.session.add(
                UserRole(user_id=user_row.id, role_id=role_ids[role_name])
            )
        elif assignment.role_id != role_ids[role_name]:
            assignment.role_id = role_ids[role_name]
    if {"totp_secret", "totp_enabled"}.issubset(columns):
        factor_rows = db.session.execute(
            text("SELECT id, totp_secret, totp_enabled FROM user")
        ).all()
        for factor_row in factor_rows:
            if not factor_row.totp_secret and not factor_row.totp_enabled:
                continue
            existing_factor = TwoFactor.query.filter_by(
                user_id=factor_row.id
            ).first()
            if existing_factor is None:
                db.session.add(
                    TwoFactor(
                        user_id=factor_row.id,
                        secret=factor_row.totp_secret,
                        enabled=bool(factor_row.totp_enabled),
                    )
                )
    db.session.commit()


def _backfill_prescription_dispenses():
    for prescription in Prescription.query.filter_by(status="dispensed").all():
        existing = PrescriptionDispense.query.filter_by(
            prescription_id=prescription.id
        ).first()
        if existing is None:
            db.session.add(
                PrescriptionDispense(
                    prescription_id=prescription.id,
                    dispensed_by=prescription.dispensed_by,
                    dispensed_at=prescription.dispensed_at or prescription.created_at,
                )
            )
    db.session.commit()
