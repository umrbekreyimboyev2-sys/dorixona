import hashlib
import re
import secrets
import string
import threading
import time
from datetime import datetime, timedelta, timezone
from functools import wraps

import pyotp
from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from flask import abort, current_app, g, make_response, redirect, request, session, url_for
from sqlalchemy import select, update

from .models import (
    AuthSession,
    AuditLog,
    BackupCode,
    Role,
    UserRole,
    db,
    utcnow,
)

password_hasher = PasswordHasher(type=Type.ID, time_cost=2, memory_cost=19456, parallelism=1)
COMMON_PASSWORDS = {
    "password123", "password1234", "qwerty12345", "1234567890", "password1",
    "admin12345", "iloveyou123", "letmein1234", "welcome1234", "abc1234567",
    "qwertyuiop", "administrator", "changeme123", "monkey12345", "dragon12345",
    "football123", "trustno1234", "sunshine123", "princess123", "0000000000",
}
AUTH_COOKIE = "pharmacy_session"
IDLE_TIMEOUT = timedelta(minutes=30)
ABSOLUTE_TIMEOUT = timedelta(hours=12)
MAX_FAILED_AUTH_ATTEMPTS = 5
LOCKOUT_DURATION = timedelta(minutes=15)


def is_user_locked(user, now=None):
    """Return True while an active temporary lockout holds; clear an expired one."""
    if not user or not user.locked_until:
        return False
    now = now or utcnow()
    if as_utc(user.locked_until) > now:
        return True
    user.failed_logins = 0
    user.locked_until = None
    return False


def record_failed_auth_attempt(user, now=None):
    """Increment failed auth attempts and lock the account at the threshold."""
    now = now or utcnow()
    if is_user_locked(user, now):
        return True
    user.failed_logins += 1
    if user.failed_logins >= MAX_FAILED_AUTH_ATTEMPTS:
        user.locked_until = now + LOCKOUT_DURATION
        return True
    return False


def clear_failed_auth_attempts(user):
    """Reset the failed-attempt counter and temporary lockout after success."""
    user.failed_logins = 0
    user.locked_until = None


def enforce_ip_rate_limit(bucket, max_requests, window_seconds=None):
    """Enforce a per-IP sliding-window limit stored on the Flask app."""
    if max_requests <= 0:
        return
    window = window_seconds or current_app.config.get("RATE_LIMIT_WINDOW_SECONDS", 60)
    state = current_app.extensions.setdefault(
        "ip_rate_limits",
        {"lock": threading.Lock(), "hits": {}},
    )
    ip_address = request.remote_addr or "unknown"
    key = (bucket, ip_address)
    now = time.monotonic()
    cutoff = now - window
    with state["lock"]:
        timestamps = [ts for ts in state["hits"].get(key, ()) if ts > cutoff]
        if len(timestamps) >= max_requests:
            state["hits"][key] = timestamps
            exceeded = True
        else:
            timestamps.append(now)
            state["hits"][key] = timestamps
            exceeded = False
    if exceeded:
        audit("rate_limit_exceeded", "denied", details=f"{bucket}:{request.path}")
        db.session.commit()
        abort(429, description="Juda ko‘p urinish. Birozdan keyin qayta urinib ko‘ring.")


def normalize_uz_phone(phone):
    value = phone.strip()
    if not re.fullmatch(r"\+998(?:[ -]?[0-9]){9}", value, re.ASCII):
        return None
    return re.sub(r"[ -]", "", value)


def generate_temporary_password(length=24):
    if length < 12:
        raise ValueError("Temporary passwords must contain at least 12 characters.")
    groups = (string.ascii_uppercase, string.ascii_lowercase, string.digits, "!@#$%&*+-_")
    characters = [secrets.choice(group) for group in groups]
    alphabet = "".join(groups)
    characters.extend(secrets.choice(alphabet) for _ in range(length - len(characters)))
    secrets.SystemRandom().shuffle(characters)
    return "".join(characters)


def hash_password(password):
    return password_hasher.hash(password)


def verify_password(stored_hash, password):
    try:
        if stored_hash.startswith("$argon2id$"):
            return password_hasher.verify(stored_hash, password)
        return False
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def validate_password(password):
    if len(password) > 128:
        return "Parol 128 belgidan oshmasligi kerak."
    if len(password) < 10:
        return "Parol kamida 10 ta belgidan iborat bo‘lishi kerak."
    if password.strip().lower() in COMMON_PASSWORDS:
        return "Bu parol keng tarqalgan va xavfsiz emas."
    return None


def token_digest(token):
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def as_utc(value):
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def audit(event, result, user_id=None, details=""):
    entry = AuditLog(
        user_id=user_id,
        actor_id=getattr(getattr(g, "user", None), "id", None),
        ip_address=request.remote_addr or "unknown",
        event=event,
        result=result,
        details=details[:500],
    )
    db.session.add(entry)
    db.session.flush()


def create_auth_session(user, mfa_at=None):
    previous_session = getattr(g, "auth_session", None)
    if previous_session:
        revoke_auth_session(previous_session)
    raw_token = secrets.token_urlsafe(32)
    now = utcnow()
    auth_session = AuthSession(
        token_hash=token_digest(raw_token),
        user_id=user.id,
        created_at=now,
        last_seen_at=now,
        expires_at=now + ABSOLUTE_TIMEOUT,
    )
    db.session.add(auth_session)
    db.session.flush()
    db.session.commit()
    target_endpoint = "main.dashboard"
    if user.must_change_password:
        target_endpoint = "auth.change_password"
    elif user.is_platform_admin and not user.totp_enabled:
        target_endpoint = "auth.totp_setup"
    response = make_response(redirect(url_for(target_endpoint)))
    response.set_cookie(
        AUTH_COOKIE,
        raw_token,
        httponly=True,
        secure=current_app.config["COOKIE_SECURE"],
        samesite="Lax",
        path="/",
        max_age=int(ABSOLUTE_TIMEOUT.total_seconds()),
    )
    session.clear()
    session["csrf_token"] = secrets.token_urlsafe(32)
    session["auth_session_id"] = auth_session.id
    if mfa_at:
        session["mfa_at"] = mfa_at.isoformat()
    return response


def revoke_auth_session(auth_session):
    if auth_session and not auth_session.revoked_at:
        auth_session.revoked_at = utcnow()


def verify_totp(user, code, allow_backup=True):
    if user.totp_enabled and user.totp_secret and pyotp.TOTP(user.totp_secret).verify(
        code or "", valid_window=1
    ):
        return True
    if allow_backup and code:
        with db.engine.connect() as connection:
            backups = connection.execute(
                select(BackupCode.id, BackupCode.code_hash).where(
                    BackupCode.user_id == user.id,
                    BackupCode.used_at.is_(None),
                )
            ).all()
        for backup_id, code_hash in backups:
            try:
                if password_hasher.verify(code_hash, code.strip().upper()):
                    consumed = db.session.execute(
                        update(BackupCode)
                        .where(
                            BackupCode.id == backup_id,
                            BackupCode.user_id == user.id,
                            BackupCode.used_at.is_(None),
                        )
                        .values(used_at=utcnow())
                    )
                    if consumed.rowcount != 1:
                        continue
                    audit("totp_backup_used", "success", user_id=user.id)
                    return True
            except (VerifyMismatchError, VerificationError, InvalidHashError):
                continue
    return False


def assign_domain_role(user, role_name, assigned_by=None):
    descriptions = {
        "patient": "Bemor: faqat o‘z retseptlarini ko‘rish.",
        "doctor": "Shifokor: biriktirilgan bemorlar uchun retsept yozish.",
        "pharmacist": "Farmatsevt: retseptni bir marta berilgan deb belgilash.",
    }
    if role_name not in descriptions:
        raise ValueError("Unsupported domain role.")
    role = Role.query.filter_by(name=role_name).first()
    if role is None:
        role = Role(name=role_name, description=descriptions[role_name])
        db.session.add(role)
        db.session.flush()
    user.role = role_name
    assignment = UserRole.query.filter_by(user_id=user.id).first()
    if assignment is None:
        assignment = UserRole(user_id=user.id, role_id=role.id)
        db.session.add(assignment)
    else:
        assignment.role_id = role.id
        assignment.assigned_by = assigned_by
        assignment.assigned_at = utcnow()
    if assigned_by is not None:
        assignment.assigned_by = assigned_by


def require_roles(*roles):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            user = getattr(g, "user", None)
            if not user:
                return redirect(url_for("auth.login"))
            if "platform_admin" in roles:
                allowed = user.is_platform_admin
            else:
                allowed = bool(
                    not user.is_platform_admin
                    and user.user_roles
                    and user.user_roles.role.name in roles
                    and user.role in roles
                )
            if not allowed:
                audit("authorization_denied", "denied", user_id=user.id, details=request.path)
                db.session.commit()
                abort(403)
            return view(*args, **kwargs)

        return wrapped

    return decorator


def require_mfa(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user = getattr(g, "user", None)
        mfa_at = session.get("mfa_at")
        if (
            not user
            or not user.totp_enabled
            or not mfa_at
            or utcnow() - datetime.fromisoformat(mfa_at) > timedelta(minutes=5)
        ):
            if user:
                audit("authorization_denied", "denied", user_id=user.id, details="mfa_required")
                db.session.commit()
            abort(403, description="Amalni bajarish uchun yaqinda TOTP tasdiqlovi kerak.")
        return view(*args, **kwargs)

    return wrapped


def install_request_security(app):
    @app.before_request
    def load_auth_session():
        g.user = None
        g.auth_session = None
        raw_token = request.cookies.get(AUTH_COOKIE)
        if raw_token:
            auth_session = AuthSession.query.filter_by(token_hash=token_digest(raw_token)).first()
            now = utcnow()
            if auth_session and not auth_session.revoked_at:
                if not auth_session.user.is_active:
                    revoke_auth_session(auth_session)
                    db.session.commit()
                elif now >= as_utc(auth_session.expires_at) or now - as_utc(auth_session.last_seen_at) > IDLE_TIMEOUT:
                    revoke_auth_session(auth_session)
                    db.session.commit()
                else:
                    auth_session.last_seen_at = now
                    g.auth_session = auth_session
                    g.user = auth_session.user
                    db.session.commit()

        if not session.get("csrf_token"):
            session["csrf_token"] = secrets.token_urlsafe(32)
        if request.method == "POST":
            supplied = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
            expected = session.get("csrf_token")
            if not expected or not supplied or not secrets.compare_digest(expected, supplied):
                if g.user:
                    audit("csrf_denied", "denied", user_id=g.user.id, details=request.path)
                    db.session.commit()
                abort(400, description="CSRF tekshiruvi muvaffaqiyatsiz tugadi.")

        endpoint = request.endpoint
        if (
            g.user
            and g.user.must_change_password
            and endpoint not in {"auth.change_password", "auth.logout", "static"}
        ):
            return redirect(url_for("auth.change_password"))
        if (
            g.user
            and g.user.is_platform_admin
            and not g.user.must_change_password
            and not g.user.totp_enabled
            and endpoint not in {"auth.totp_setup", "auth.logout", "static"}
        ):
            return redirect(url_for("auth.totp_setup"))

    @app.context_processor
    def inject_template_values():
        return {"csrf_token": session.get("csrf_token", "")}

    @app.after_request
    def set_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault("Cache-Control", "no-store")
        return response
