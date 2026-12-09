import base64
import hashlib
import logging
import re
import secrets
import smtplib
from datetime import timedelta
from email.message import EmailMessage
from io import BytesIO
from urllib.parse import urljoin

import pyotp
import qrcode
import requests
from authlib.integrations.base_client.errors import OAuthError
from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from joserfc.errors import JoseError
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError

from . import oauth
from .models import (
    AuthSession,
    BackupCode,
    DoctorPatientAssignment,
    PasswordReset,
    Prescription,
    PrescriptionDispense,
    User,
    db,
    utcnow,
)
from .security import (
    AUTH_COOKIE,
    assign_domain_role,
    audit,
    clear_failed_auth_attempts,
    create_auth_session,
    enforce_ip_rate_limit,
    hash_password,
    is_user_locked,
    normalize_uz_phone,
    record_failed_auth_attempt,
    require_roles,
    revoke_auth_session,
    token_digest,
    as_utc,
    require_mfa,
    validate_password,
    verify_password,
    verify_totp,
)

auth_bp = Blueprint("auth", __name__, url_prefix="/auth")
main_bp = Blueprint("main", __name__)
logger = logging.getLogger(__name__)
ALLOWED_ROLES = {"patient", "doctor", "pharmacist"}
EMAIL_LOCAL_PART = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+", re.ASCII)
EMAIL_DOMAIN_LABEL = re.compile(
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", re.ASCII
)


def _password_from_request():
    return request.form.get("password", "")


def _is_valid_email(email):
    if len(email) > 254 or email.count("@") != 1:
        return False
    local, domain = email.rsplit("@", 1)
    if (
        not local
        or len(local) > 64
        or local.startswith(".")
        or local.endswith(".")
        or ".." in local
        or not EMAIL_LOCAL_PART.fullmatch(local)
    ):
        return False
    labels = domain.split(".")
    return (
        len(domain) <= 253
        and len(labels) >= 2
        and all(EMAIL_DOMAIN_LABEL.fullmatch(label) for label in labels)
    )


def _find_auth_user(identifier):
    phone_number = normalize_uz_phone(identifier)
    if phone_number:
        return User.query.filter_by(phone_number=phone_number).first()
    email = identifier.strip().lower()
    if _is_valid_email(email):
        return User.query.filter_by(email=email).first()
    return None


def _send_reset_email(user, raw_token):
    host = current_app.config["SMTP_HOST"]
    sender = current_app.config["MAIL_FROM"]
    if not host or not sender:
        logger.error("Password-reset email is not configured; SMTP_HOST and MAIL_FROM are required.")
        return
    message = EmailMessage()
    message["Subject"] = "Dorixona tizimi — parolni tiklash"
    message["From"] = sender
    message["To"] = user.recovery_email or user.email
    reset_path = url_for("auth.reset_password", token=raw_token)
    link = urljoin(f"{current_app.config['PUBLIC_ORIGIN']}/", reset_path.lstrip("/"))
    message.set_content(
        "Parolni tiklash uchun quyidagi havoladan 15 daqiqa ichida foydalaning:\n"
        f"{link}\n\nAgar bu so‘rovni siz yubormagan bo‘lsangiz, xabarni e’tiborsiz qoldiring."
    )
    with smtplib.SMTP(host, current_app.config["SMTP_PORT"], timeout=10) as smtp:
        smtp.starttls()
        username = current_app.config["SMTP_USERNAME"]
        if username:
            smtp.login(username, current_app.config["SMTP_PASSWORD"])
        smtp.send_message(message)


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        enforce_ip_rate_limit("register", current_app.config["RATE_LIMIT_REGISTER_MAX"])
        name = request.form.get("name", "").strip()
        phone_number = normalize_uz_phone(request.form.get("phone_number", ""))
        recovery_email = request.form.get("recovery_email", "").strip().lower()
        password = _password_from_request()
        selected_role = request.form.get("role", "patient")
        password_error = validate_password(password)
        if (
            not name
            or len(name) > 120
            or not phone_number
            or (recovery_email and not _is_valid_email(recovery_email))
        ):
            flash("Ism va O‘zbekiston telefon raqamini to‘g‘ri kiriting.", "error")
        elif selected_role not in ALLOWED_ROLES:
            flash("Tanlangan rol noto‘g‘ri.", "error")
        elif password_error:
            flash(password_error, "error")
        elif User.query.filter_by(phone_number=phone_number).first():
            flash("Ro‘yxatdan o‘tish amalga oshmadi. Kiritilgan ma’lumotlarni tekshiring.", "error")
        else:
            requested_role = (
                selected_role if selected_role in {"doctor", "pharmacist"} else None
            )
            user = User(
                name=name,
                phone_number=phone_number,
                recovery_email=recovery_email or None,
                password_hash=hash_password(password),
                role="patient",
                requested_role=requested_role,
                is_active=requested_role is None,
            )
            db.session.add(user)
            db.session.flush()
            assign_domain_role(user, "patient")
            audit(
                "role_request" if requested_role else "register",
                "success",
                user_id=user.id,
                details=f"requested_role={requested_role}" if requested_role else "",
            )
            try:
                db.session.commit()
            except IntegrityError:
                db.session.rollback()
                flash(
                    "Ro‘yxatdan o‘tish amalga oshmadi. Kiritilgan ma’lumotlarni tekshiring.",
                    "error",
                )
                return render_template("register.html")
            if requested_role:
                flash(
                    "Hisob yaratildi. Shifokor yoki dorixonachi roli administrator "
                    "tasdig‘ini kutmoqda.",
                    "success",
                )
            else:
                flash("Hisob yaratildi. Endi tizimga kiring.", "success")
            return redirect(url_for("auth.login"))
    return render_template("register.html")


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        enforce_ip_rate_limit("login", current_app.config["RATE_LIMIT_LOGIN_MAX"])
        identifier = (
            request.form.get("identifier")
            or request.form.get("phone_number")
            or request.form.get("email", "")
        ).strip()
        selected_role = request.form.get("role", "patient")
        password = _password_from_request()
        user = _find_auth_user(identifier)
        now = utcnow()
        is_locked = is_user_locked(user, now)
        is_inactive = bool(user and not user.is_active)
        password_ok = bool(
            user
            and not is_inactive
            and user.password_hash
            and not is_locked
            and verify_password(user.password_hash, password)
        )
        assigned_role = (
            user.user_roles.role.name
            if user and user.user_roles and user.user_roles.role
            else None
        )
        role_ok = bool(
            user
            and selected_role in ALLOWED_ROLES
            and user.role == selected_role
            and assigned_role == selected_role
        )
        if password_ok and not role_ok:
            audit(
                "login_role_mismatch",
                "denied",
                user_id=user.id,
                details="invalid_selected_role"
                if selected_role not in ALLOWED_ROLES
                else f"selected={selected_role}",
            )
        totp_code = request.form.get("totp_code", "")
        mfa_ok = bool(
            password_ok
            and role_ok
            and (not user.totp_enabled or verify_totp(user, totp_code))
        )
        if not mfa_ok:
            if is_inactive:
                event = (
                    "login_blocked_user"
                    if user.password_hash and verify_password(user.password_hash, password)
                    else "login_failed"
                )
                audit(event, "denied", user_id=user.id)
            elif user and not is_locked:
                record_failed_auth_attempt(user, now)
                if password_ok and role_ok and user.totp_enabled:
                    audit("totp_verified", "denied", user_id=user.id)
                audit("login_failed", "denied", user_id=user.id)
            else:
                audit("login_failed", "denied")
            db.session.commit()
            flash("Kirish amalga oshmadi. Ma’lumotlarni yoki 2FA kodini tekshiring.", "error")
        else:
            clear_failed_auth_attempts(user)
            if user.totp_enabled:
                audit("totp_verified", "success", user_id=user.id)
            audit("login", "success", user_id=user.id)
            db.session.commit()
            response = create_auth_session(user, mfa_at=now if user.totp_enabled else None)
            return response
    if not session.get("csrf_token"):
        session["csrf_token"] = secrets.token_urlsafe(32)
    return render_template("login.html")


@auth_bp.route("/logout", methods=["POST"])
def logout():
    if g.auth_session:
        audit("logout", "success", user_id=g.user.id)
        revoke_auth_session(g.auth_session)
        db.session.commit()
    session.clear()
    response = redirect(url_for("auth.login"))
    response.delete_cookie(AUTH_COOKIE, path="/")
    return response


@auth_bp.route("/change-password", methods=["GET", "POST"])
def change_password():
    if not g.user:
        return redirect(url_for("auth.login"))
    if not g.user.must_change_password:
        return redirect(url_for("main.dashboard"))

    if request.method == "POST":
        current_password = request.form.get("current_password", "")
        new_password = request.form.get("new_password", "")
        confirm_password = request.form.get("confirm_password", "")
        error = validate_password(new_password)
        if not verify_password(g.user.password_hash, current_password):
            flash("Joriy vaqtinchalik parol noto‘g‘ri.", "error")
        elif error:
            flash(error, "error")
        elif new_password != confirm_password:
            flash("Yangi parollar mos kelmadi.", "error")
        elif verify_password(g.user.password_hash, new_password):
            flash("Yangi parol vaqtinchalik paroldan farq qilishi kerak.", "error")
        else:
            g.user.password_hash = hash_password(new_password)
            g.user.must_change_password = False
            now = utcnow()
            AuthSession.query.filter(
                AuthSession.user_id == g.user.id,
                AuthSession.id != g.auth_session.id,
                AuthSession.revoked_at.is_(None),
            ).update(
                {AuthSession.revoked_at: now},
                synchronize_session=False,
            )
            audit("admin_temporary_password_changed", "success", user_id=g.user.id)
            db.session.commit()
            flash("Parol yangilandi.", "success")
            if g.user.is_platform_admin and not g.user.totp_enabled:
                return redirect(url_for("auth.totp_setup"))
            return redirect(url_for("main.dashboard"))

    return render_template("change_password.html")


@auth_bp.route("/logout-all", methods=["POST"])
def logout_all():
    if not g.user:
        return redirect(url_for("auth.login"))
    now = utcnow()
    AuthSession.query.filter_by(user_id=g.user.id, revoked_at=None).update(
        {AuthSession.revoked_at: now}, synchronize_session=False
    )
    audit("logout_all", "success", user_id=g.user.id)
    db.session.commit()
    session.clear()
    response = redirect(url_for("auth.login"))
    response.delete_cookie(AUTH_COOKIE, path="/")
    return response


@auth_bp.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if request.method == "POST":
        enforce_ip_rate_limit("forgot_password", current_app.config["RATE_LIMIT_RESET_MAX"])
        identifier = (
            request.form.get("identifier")
            or request.form.get("email", "")
        ).strip()
        user = _find_auth_user(identifier)
        destination = (user.recovery_email or user.email) if user else None
        if user and user.password_hash and destination:
            now = utcnow()
            recent_requests = PasswordReset.query.filter(
                PasswordReset.user_id == user.id,
                PasswordReset.created_at >= now - timedelta(minutes=15),
            ).count()
            if recent_requests >= 3:
                audit("password_reset_rate_limited", "denied", user_id=user.id)
                db.session.commit()
            else:
                raw_token = secrets.token_urlsafe(32)
                reset = PasswordReset(
                    user_id=user.id,
                    token_hash=token_digest(raw_token),
                    expires_at=now + timedelta(minutes=15),
                )
                db.session.add(reset)
                audit("password_reset_requested", "success", user_id=user.id)
                db.session.commit()
                try:
                    _send_reset_email(user, raw_token)
                except (OSError, smtplib.SMTPException):
                    logger.exception("Could not deliver a password-reset message.")
        elif user and user.password_hash:
            audit(
                "password_reset_unavailable",
                "denied",
                user_id=user.id,
                details="no_recovery_email",
            )
            db.session.commit()
        flash(
            "Agar bu telefon raqami yoki eski email tiklash uchun yaroqli bo‘lsa, "
            "yo‘riqnoma yuboriladi. SMS orqali tiklash hozircha mavjud emas.",
            "success",
        )
        return redirect(url_for("auth.login"))
    return render_template("forgot_password.html")


@auth_bp.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token):
    reset = PasswordReset.query.filter_by(token_hash=token_digest(token)).first()
    valid = bool(reset and not reset.used_at and as_utc(reset.expires_at) > utcnow())
    if request.method == "POST":
        enforce_ip_rate_limit("reset_password", current_app.config["RATE_LIMIT_RESET_MAX"])
        password = _password_from_request()
        error = validate_password(password)
        if not valid:
            flash("Tiklash havolasi yaroqsiz yoki muddati tugagan.", "error")
        elif error:
            flash(error, "error")
        else:
            reset.used_at = utcnow()
            reset.user.password_hash = hash_password(password)
            clear_failed_auth_attempts(reset.user)
            reset.user.must_change_password = False
            PasswordReset.query.filter_by(user_id=reset.user_id, used_at=None).update(
                {PasswordReset.used_at: utcnow()}, synchronize_session=False
            )
            AuthSession.query.filter_by(user_id=reset.user_id, revoked_at=None).update(
                {AuthSession.revoked_at: utcnow()}, synchronize_session=False
            )
            audit("password_reset", "success", user_id=reset.user_id)
            db.session.commit()
            flash("Parol yangilandi. Yangi parol bilan kiring.", "success")
            return redirect(url_for("auth.login"))
    if not valid:
        abort(400, description="Tiklash havolasi yaroqsiz yoki muddati tugagan.")
    return render_template("reset_password.html")


@auth_bp.route("/google")
def google_login():
    if not current_app.config["GOOGLE_CLIENT_ID"] or not current_app.config["GOOGLE_CLIENT_SECRET"]:
        flash("Google orqali kirish sozlanmagan. .env qiymatlarini tekshiring.", "error")
        return redirect(url_for("auth.login"))
    selected_role = request.args.get("role", "patient")
    if selected_role not in ALLOWED_ROLES:
        abort(400, description="Tanlangan rol noto‘g‘ri.")
    session.pop("pending_totp_user_id", None)
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    session["google_state"] = state
    session["google_nonce"] = nonce
    session["google_verifier"] = verifier
    session["google_role"] = selected_role
    redirect_uri = current_app.config["GOOGLE_REDIRECT_URI"]
    return oauth.google.authorize_redirect(
        redirect_uri,
        state=state,
        nonce=nonce,
        code_challenge=challenge,
        code_challenge_method="S256",
    )


@auth_bp.route("/google/callback")
def google_callback():
    if not current_app.config["GOOGLE_CLIENT_ID"] or not current_app.config["GOOGLE_CLIENT_SECRET"]:
        abort(400, description="Google OAuth sozlanmagan.")
    expected_state = session.pop("google_state", None)
    nonce = session.pop("google_nonce", None)
    verifier = session.pop("google_verifier", None)
    selected_role = session.pop("google_role", "patient")
    returned_state = request.args.get("state")
    if (
        not expected_state
        or not returned_state
        or not secrets.compare_digest(expected_state, returned_state)
        or not nonce
        or not verifier
        or selected_role not in ALLOWED_ROLES
    ):
        audit("google_state_failed", "denied")
        db.session.commit()
        abort(400, description="Google kirishidagi state tekshiruvi muvaffaqiyatsiz tugadi.")
    try:
        token = oauth.google.authorize_access_token(code_verifier=verifier)
        claims = token.get("userinfo") or {}
    except (OAuthError, JoseError, requests.RequestException, ValueError, TypeError):
        audit("google_token_failed", "denied")
        db.session.commit()
        abort(400, description="Google ID token tekshiruvdan o‘tmadi.")

    email = str(claims.get("email", "")).strip().lower()
    subject = claims.get("sub")
    email_verified = claims.get("email_verified") is True
    hosted_domain = current_app.config["GOOGLE_HOSTED_DOMAIN"]
    if not email or not subject or not email_verified:
        audit("google_identity_failed", "denied")
        db.session.commit()
        abort(403, description="Google email manzili tasdiqlanmagan.")
    if hosted_domain and claims.get("hd") != hosted_domain:
        audit("google_domain_failed", "denied")
        db.session.commit()
        abort(403, description="Ushbu Google domeniga ruxsat berilmagan.")

    user = User.query.filter_by(google_sub=subject).first()
    if user is None:
        user = User.query.filter_by(email=email).first()
        if user and not email_verified:
            abort(403)
        if user:
            if user.google_sub and user.google_sub != subject:
                audit(
                    "google_identity_failed",
                    "denied",
                    user_id=user.id,
                    details="google_sub_mismatch",
                )
                db.session.commit()
                abort(403, description="Google hisob identifikatori mos kelmadi.")
            user.google_sub = subject
            user.email_verified = True
        else:
            if selected_role != "patient":
                audit("google_role_mismatch", "denied", details=f"selected={selected_role}")
                db.session.commit()
                abort(403, description="Google orqali yangi hisob faqat bemor sifatida yaratiladi.")
            user = User(
                name=(claims.get("name") or email.split("@", 1)[0])[:120],
                email=email,
                google_sub=subject,
                email_verified=True,
                role="patient",
            )
            db.session.add(user)
            db.session.flush()
            assign_domain_role(user, "patient")

    assigned_role = (
        user.user_roles.role.name
        if user.user_roles and user.user_roles.role
        else None
    )
    if user.role != selected_role or assigned_role != selected_role:
        audit(
            "google_role_mismatch",
            "denied",
            user_id=user.id,
            details=f"selected={selected_role}",
        )
        db.session.commit()
        abort(403, description="Tanlangan rol hisobingizga mos emas.")

    if not user.is_active:
        audit("login_blocked_user", "denied", user_id=user.id)
        db.session.commit()
        abort(403, description="Hisob vaqtincha bloklangan.")

    if user.totp_enabled:
        session["pending_totp_user_id"] = user.id
        db.session.commit()
        return redirect(url_for("auth.verify_pending_totp"))
    audit("google_login", "success", user_id=user.id)
    db.session.commit()
    return create_auth_session(user, mfa_at=utcnow() if user.totp_enabled else None)


@auth_bp.route("/totp/verify", methods=["GET", "POST"])
def verify_pending_totp():
    pending_user_id = session.get("pending_totp_user_id")
    user = db.session.get(User, pending_user_id) if pending_user_id else None
    if not user or not user.totp_enabled:
        session.pop("pending_totp_user_id", None)
        return redirect(url_for("auth.login"))
    if not user.is_active:
        session.pop("pending_totp_user_id", None)
        audit("login_blocked_user", "denied", user_id=user.id)
        db.session.commit()
        abort(403, description="Hisob vaqtincha bloklangan.")
    now = utcnow()
    if is_user_locked(user, now):
        session.pop("pending_totp_user_id", None)
        audit("totp_verified", "denied", user_id=user.id)
        audit("google_mfa_failed", "denied", user_id=user.id)
        db.session.commit()
        abort(403, description="Hisob 15 daqiqaga vaqtincha bloklangan.")
    if request.method == "POST":
        if verify_totp(user, request.form.get("totp_code", "")):
            session.pop("pending_totp_user_id", None)
            clear_failed_auth_attempts(user)
            audit("totp_verified", "success", user_id=user.id)
            audit("google_login", "success", user_id=user.id)
            db.session.commit()
            return create_auth_session(user, mfa_at=utcnow())
        locked = record_failed_auth_attempt(user, now)
        if locked:
            session.pop("pending_totp_user_id", None)
        audit("google_mfa_failed", "denied", user_id=user.id)
        db.session.commit()
        if locked:
            abort(403, description="Hisob 15 daqiqaga vaqtincha bloklandi.")
        flash("2FA kodi noto‘g‘ri.", "error")
    return render_template("totp_verify.html")


@auth_bp.route("/totp/setup", methods=["GET", "POST"])
def totp_setup():
    if not g.user:
        return redirect(url_for("auth.login"))
    now = utcnow()
    if is_user_locked(g.user, now):
        audit("totp_verified", "denied", user_id=g.user.id, details="account_locked")
        db.session.commit()
        abort(403, description="Hisob 15 daqiqaga vaqtincha bloklangan.")
    if request.method == "POST":
        if g.user.totp_enabled:
            if request.form.get("action") != "rotate_backup_codes":
                abort(409, description="TOTP allaqachon yoqilgan.")
            if not verify_totp(
                g.user, request.form.get("totp_code", ""), allow_backup=False
            ):
                locked = record_failed_auth_attempt(g.user, now)
                audit("totp_verified", "denied", user_id=g.user.id)
                audit("totp_backup_codes_rotated", "denied", user_id=g.user.id)
                db.session.commit()
                if locked:
                    abort(403, description="Hisob 15 daqiqaga vaqtincha bloklandi.")
                flash("Zaxira kodlarini yangilash uchun amaldagi TOTP kodi kerak.", "error")
            else:
                clear_failed_auth_attempts(g.user)
                codes = _issue_backup_codes(g.user)
                session["new_backup_codes"] = codes
                session["mfa_at"] = now.isoformat()
                audit("totp_backup_codes_rotated", "success", user_id=g.user.id)
                db.session.commit()
                return redirect(url_for("auth.totp_setup"))
        elif g.user.totp_secret and pyotp.TOTP(g.user.totp_secret).verify(
            request.form.get("totp_code", ""), valid_window=1
        ):
            clear_failed_auth_attempts(g.user)
            g.user.totp_enabled = True
            codes = _issue_backup_codes(g.user)
            session["new_backup_codes"] = codes
            session["mfa_at"] = now.isoformat()
            audit("totp_verified", "success", user_id=g.user.id)
            audit("totp_enabled", "success", user_id=g.user.id)
            db.session.commit()
            flash("2FA faollashtirildi. Zaxira kodlarini hozir saqlab oling.", "success")
            return redirect(url_for("auth.totp_setup"))
        else:
            locked = record_failed_auth_attempt(g.user, now)
            audit("totp_verified", "denied", user_id=g.user.id)
            db.session.commit()
            if locked:
                abort(403, description="Hisob 15 daqiqaga vaqtincha bloklandi.")
            flash("TOTP kodi noto‘g‘ri.", "error")
    if not g.user.totp_secret:
        g.user.totp_secret = pyotp.random_base32()
        db.session.commit()
    uri = pyotp.TOTP(g.user.totp_secret).provisioning_uri(
        name=g.user.phone_number or g.user.email or str(g.user.id),
        issuer_name="Dorixona retsept tizimi",
    )
    image = qrcode.make(uri)
    buffer = BytesIO()
    image.save(buffer, format="PNG")
    qr_data = base64.b64encode(buffer.getvalue()).decode("ascii")
    backup_codes = session.pop("new_backup_codes", [])
    return render_template(
        "totp_setup.html",
        uri=uri,
        qr_data=qr_data,
        enabled=g.user.totp_enabled,
        backup_codes=backup_codes,
    )


def _issue_backup_codes(user):
    BackupCode.query.filter_by(user_id=user.id).delete(synchronize_session=False)
    codes = []
    for _ in range(10):
        code = secrets.token_hex(5).upper()
        db.session.add(
            BackupCode(user_id=user.id, code_hash=hash_password(code))
        )
        codes.append(code)
    return codes


@auth_bp.route("/totp/disable", methods=["POST"])
def totp_disable():
    if not g.user:
        return redirect(url_for("auth.login"))
    if g.user.is_platform_admin or g.user.role != "patient":
        audit("totp_disable_denied", "denied", user_id=g.user.id)
        db.session.commit()
        abort(403, description="Faqat bemor o‘zining ixtiyoriy 2FA sozlamasini o‘zgartira oladi.")
    now = utcnow()
    if is_user_locked(g.user, now):
        audit("totp_verified", "denied", user_id=g.user.id, details="account_locked")
        audit("totp_disable_denied", "denied", user_id=g.user.id, details="account_locked")
        db.session.commit()
        abort(403, description="Hisob 15 daqiqaga vaqtincha bloklangan.")
    if not g.user.totp_enabled or not verify_totp(
        g.user, request.form.get("totp_code", "")
    ):
        locked = record_failed_auth_attempt(g.user, now) if g.user.totp_enabled else False
        audit("totp_verified", "denied", user_id=g.user.id)
        audit("totp_disable_denied", "denied", user_id=g.user.id)
        db.session.commit()
        if locked:
            abort(403, description="Hisob 15 daqiqaga vaqtincha bloklandi.")
        abort(403, description="2FA’ni o‘chirish uchun amaldagi TOTP kodi talab qilinadi.")
    clear_failed_auth_attempts(g.user)
    g.user.totp_enabled = False
    g.user.totp_secret = None
    BackupCode.query.filter_by(user_id=g.user.id).delete(synchronize_session=False)
    session.pop("mfa_at", None)
    audit("totp_verified", "success", user_id=g.user.id)
    audit("totp_disabled", "success", user_id=g.user.id)
    db.session.commit()
    flash("Ixtiyoriy 2FA o‘chirildi.", "success")
    return redirect(url_for("auth.totp_setup"))


@main_bp.route("/")
def home():
    if g.user:
        return redirect(url_for("main.dashboard"))
    return render_template("home.html")


@main_bp.route("/dashboard")
def dashboard():
    if not g.user:
        return redirect(url_for("auth.login"))
    return render_template("dashboard.html", user=g.user)


def _verify_doctor_totp_or_abort(event_name, description, details=""):
    """Verify current TOTP for sensitive doctor actions with shared lockout checks."""
    now = utcnow()
    if is_user_locked(g.user, now):
        lock_details = f"{details} account_locked".strip()
        audit(event_name, "denied", user_id=g.user.id, details=lock_details)
        db.session.commit()
        abort(403, description="Hisob 15 daqiqaga vaqtincha bloklangan.")
    if not g.user.totp_enabled or not verify_totp(
        g.user, request.form.get("totp_code", ""), allow_backup=False
    ):
        locked = record_failed_auth_attempt(g.user, now) if g.user.totp_enabled else False
        audit(event_name, "denied", user_id=g.user.id, details=details)
        db.session.commit()
        if locked:
            abort(403, description="Hisob 15 daqiqaga vaqtincha bloklandi.")
        abort(403, description=description)
    if g.user.failed_logins or g.user.locked_until:
        clear_failed_auth_attempts(g.user)
        db.session.commit()


@main_bp.route("/prescriptions", methods=["GET", "POST"])
def prescriptions():
    if not g.user:
        return redirect(url_for("auth.login"))
    if g.user.is_platform_admin:
        audit(
            "authorization_denied",
            "denied",
            user_id=g.user.id,
            details="prescriptions_platform_admin",
        )
        db.session.commit()
        abort(403)
    if request.method == "POST":
        if g.user.role != "doctor":
            audit("authorization_denied", "denied", user_id=g.user.id, details="prescription_create")
            db.session.commit()
            abort(403)
        _verify_doctor_totp_or_abort(
            "prescription_create_mfa_denied",
            "Retsept yozish uchun shifokor TOTP kodi talab qilinadi.",
        )
        patient_identifier = (
            request.form.get("patient_identifier")
            or request.form.get("patient_email", "")
        ).strip()
        patient = _find_auth_user(patient_identifier)
        if patient and patient.role != "patient":
            patient = None
        assignment = (
            DoctorPatientAssignment.query.filter_by(
                doctor_id=g.user.id, patient_id=patient.id
            ).first()
            if patient
            else None
        )
        medicine = request.form.get("medicine", "").strip()
        dosage = request.form.get("dosage", "").strip()
        instructions = request.form.get("instructions", "").strip()
        if patient and not assignment:
            audit(
                "prescription_create_denied",
                "denied",
                user_id=patient.id,
                details="doctor_patient_assignment_missing",
            )
            db.session.commit()
            abort(404, description="Bemor topilmadi yoki shifokorga biriktirilmagan.")
        if not patient or not medicine or not dosage or len(medicine) > 160 or len(dosage) > 160:
            flash("Bemor telefon/emaili va dori/doza maydonlarini to‘g‘ri to‘ldiring.", "error")
        elif len(instructions) > 1000:
            flash("Ko‘rsatmalar 1000 belgidan oshmasligi kerak.", "error")
        else:
            prescription = Prescription(
                patient_id=patient.id,
                doctor_id=g.user.id,
                medicine=medicine,
                dosage=dosage,
                instructions=instructions,
            )
            db.session.add(prescription)
            db.session.flush()
            audit("prescription_created", "success", user_id=patient.id, details=f"prescription_id={prescription.id}")
            db.session.commit()
            flash("Retsept yozildi.", "success")
            return redirect(url_for("main.prescriptions"))

    if g.user.role == "patient":
        rows = Prescription.query.filter_by(patient_id=g.user.id).order_by(Prescription.created_at.desc()).all()
    elif g.user.role == "doctor":
        rows = (
            Prescription.query.join(
                DoctorPatientAssignment,
                (DoctorPatientAssignment.doctor_id == Prescription.doctor_id)
                & (DoctorPatientAssignment.patient_id == Prescription.patient_id),
            )
            .filter(Prescription.doctor_id == g.user.id)
            .order_by(Prescription.created_at.desc())
            .all()
        )
    elif g.user.role == "pharmacist":
        rows = Prescription.query.order_by(Prescription.created_at.desc()).all()
    else:
        audit(
            "authorization_denied",
            "denied",
            user_id=g.user.id,
            details="prescriptions_list",
        )
        db.session.commit()
        abort(403)
    patients = (
        User.query.join(
            DoctorPatientAssignment,
            DoctorPatientAssignment.patient_id == User.id,
        )
        .filter(DoctorPatientAssignment.doctor_id == g.user.id)
        .order_by(User.name)
        .all()
        if g.user.role == "doctor"
        else []
    )
    return render_template("prescriptions.html", prescriptions=rows, patients=patients)


@main_bp.route("/prescriptions/<int:prescription_id>")
def prescription_detail(prescription_id):
    if not g.user:
        return redirect(url_for("auth.login"))
    if g.user.is_platform_admin:
        audit(
            "authorization_denied",
            "denied",
            user_id=g.user.id,
            details="prescription_detail_platform_admin",
        )
        db.session.commit()
        abort(403)
    query = Prescription.query.filter_by(id=prescription_id)
    if g.user.role == "patient":
        query = query.filter_by(patient_id=g.user.id)
    elif g.user.role == "doctor":
        query = query.filter_by(doctor_id=g.user.id).join(
            DoctorPatientAssignment,
            (DoctorPatientAssignment.doctor_id == Prescription.doctor_id)
            & (DoctorPatientAssignment.patient_id == Prescription.patient_id),
        )
    elif g.user.role != "pharmacist":
        audit(
            "authorization_denied",
            "denied",
            user_id=g.user.id,
            details="prescription_detail",
        )
        db.session.commit()
        abort(403)
    prescription = query.first_or_404()
    can_edit = bool(
        g.user.role == "doctor"
        and prescription.doctor_id == g.user.id
        and prescription.status == "active"
        and prescription.cancelled_at is None
    )
    return render_template(
        "prescription_detail.html",
        prescription=prescription,
        can_edit=can_edit,
        can_cancel=can_edit,
    )


@main_bp.route("/prescriptions/<int:prescription_id>/edit", methods=["POST"])
def edit_prescription(prescription_id):
    if not g.user:
        return redirect(url_for("auth.login"))
    if g.user.is_platform_admin or g.user.role != "doctor":
        audit(
            "authorization_denied",
            "denied",
            user_id=g.user.id,
            details="prescription_edit",
        )
        db.session.commit()
        abort(403)

    prescription = (
        Prescription.query.filter_by(id=prescription_id, doctor_id=g.user.id)
        .join(
            DoctorPatientAssignment,
            (DoctorPatientAssignment.doctor_id == Prescription.doctor_id)
            & (DoctorPatientAssignment.patient_id == Prescription.patient_id),
        )
        .first_or_404()
    )
    if prescription.status != "active" or prescription.cancelled_at is not None:
        abort(409, description="Berilgan retseptni tahrirlab bo‘lmaydi.")
    _verify_doctor_totp_or_abort(
        "prescription_edit_mfa_denied",
        "Retseptni tahrirlash uchun TOTP kodi talab qilinadi.",
        details=f"prescription_id={prescription.id}",
    )

    medicine = request.form.get("medicine", "").strip()
    dosage = request.form.get("dosage", "").strip()
    instructions = request.form.get("instructions", "").strip()
    if not medicine or not dosage or len(medicine) > 160 or len(dosage) > 160:
        flash("Dori va doza maydonlarini to‘g‘ri to‘ldiring.", "error")
        return redirect(
            url_for("main.prescription_detail", prescription_id=prescription.id)
        )
    if len(instructions) > 1000:
        flash("Ko‘rsatmalar 1000 belgidan oshmasligi kerak.", "error")
        return redirect(
            url_for("main.prescription_detail", prescription_id=prescription.id)
        )

    prescription.medicine = medicine
    prescription.dosage = dosage
    prescription.instructions = instructions
    audit(
        "prescription_updated",
        "success",
        user_id=prescription.patient_id,
        details=f"prescription_id={prescription.id}",
    )
    db.session.commit()
    flash("Retsept yangilandi.", "success")
    return redirect(
        url_for("main.prescription_detail", prescription_id=prescription.id)
    )


@main_bp.route("/prescriptions/<int:prescription_id>/cancel", methods=["POST"])
def cancel_prescription(prescription_id):
    if not g.user:
        return redirect(url_for("auth.login"))
    if g.user.is_platform_admin or g.user.role != "doctor":
        audit(
            "authorization_denied",
            "denied",
            user_id=g.user.id,
            details="prescription_cancel",
        )
        db.session.commit()
        abort(403)

    prescription = (
        Prescription.query.filter_by(id=prescription_id, doctor_id=g.user.id)
        .join(
            DoctorPatientAssignment,
            (DoctorPatientAssignment.doctor_id == Prescription.doctor_id)
            & (DoctorPatientAssignment.patient_id == Prescription.patient_id),
        )
        .first_or_404()
    )
    if prescription.status != "active" or prescription.cancelled_at is not None:
        abort(409, description="Faqat faol retsept bekor qilinishi mumkin.")

    reason = request.form.get("reason", "").strip()
    if not reason or len(reason) > 500:
        flash("Bekor qilish sababini 1–500 belgi bilan kiriting.", "error")
        return redirect(
            url_for("main.prescription_detail", prescription_id=prescription.id)
        )
    _verify_doctor_totp_or_abort(
        "prescription_cancel_mfa_denied",
        "Retseptni bekor qilish uchun TOTP kodi talab qilinadi.",
        details=f"prescription_id={prescription.id}",
    )
    now = utcnow()

    assignment_exists = select(DoctorPatientAssignment.id).where(
        DoctorPatientAssignment.doctor_id == g.user.id,
        DoctorPatientAssignment.patient_id == Prescription.patient_id,
    ).exists()
    result = db.session.execute(
        update(Prescription)
        .where(
            Prescription.id == prescription.id,
            Prescription.doctor_id == g.user.id,
            Prescription.status == "active",
            Prescription.cancelled_at.is_(None),
            assignment_exists,
        )
        .values(cancelled_at=now, cancellation_reason=reason)
    )
    if result.rowcount != 1:
        db.session.rollback()
        audit(
            "prescription_cancel_denied",
            "denied",
            user_id=g.user.id,
            details=f"prescription_id={prescription.id}",
        )
        db.session.commit()
        abort(409, description="Retsept allaqachon o‘zgartirilgan.")
    audit(
        "prescription_cancelled",
        "success",
        user_id=prescription.patient_id,
        details=f"prescription_id={prescription.id}",
    )
    db.session.commit()
    flash("Retsept bekor qilindi; tibbiy yozuv saqlab qolindi.", "success")
    return redirect(
        url_for("main.prescription_detail", prescription_id=prescription.id)
    )


@main_bp.route("/prescriptions/<int:prescription_id>/dispense", methods=["POST"])
@require_roles("pharmacist")
def dispense_prescription(prescription_id):
    try:
        result = db.session.execute(
            update(Prescription)
            .where(
                Prescription.id == prescription_id,
                Prescription.status == "active",
                Prescription.cancelled_at.is_(None),
                ~Prescription.dispense_event.has(),
            )
            .values(status="dispensed", dispensed_by=g.user.id, dispensed_at=utcnow())
        )
        if result.rowcount != 1:
            audit(
                "prescription_dispense_denied",
                "denied",
                user_id=g.user.id,
                details=f"prescription_id={prescription_id}",
            )
            db.session.commit()
            abort(404, description="Retsept topilmadi yoki avval berilgan.")
        db.session.add(
            PrescriptionDispense(
                prescription_id=prescription_id,
                dispensed_by=g.user.id,
            )
        )
        audit(
            "prescription_dispensed",
            "success",
            details=f"prescription_id={prescription_id}",
        )
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        existing = PrescriptionDispense.query.filter_by(
            prescription_id=prescription_id
        ).first()
        if existing is None:
            raise
        audit(
            "prescription_dispense_denied",
            "denied",
            user_id=g.user.id,
            details=f"prescription_id={prescription_id}",
        )
        db.session.commit()
        abort(404, description="Retsept topilmadi yoki avval berilgan.")
    flash("Retsept berildi deb belgilandi.", "success")
    return redirect(url_for("main.prescriptions"))


@main_bp.route("/admin/users")
@require_roles("platform_admin")
@require_mfa
def admin_users():
    users = User.query.order_by(User.id).all()
    doctors = User.query.filter_by(role="doctor").order_by(User.name).all()
    patients = User.query.filter_by(role="patient").order_by(User.name).all()
    assignments = DoctorPatientAssignment.query.order_by(
        DoctorPatientAssignment.created_at.desc()
    ).all()
    return render_template(
        "admin_users.html",
        users=users,
        roles=sorted(ALLOWED_ROLES),
        doctors=doctors,
        patients=patients,
        assignments=assignments,
    )


@main_bp.route("/admin/doctor-patients", methods=["POST"])
@require_roles("platform_admin")
@require_mfa
def assign_doctor_patient():
    doctor = db.session.get(User, request.form.get("doctor_id", type=int))
    patient = db.session.get(User, request.form.get("patient_id", type=int))
    if not doctor or doctor.role != "doctor" or not patient or patient.role != "patient":
        audit("doctor_patient_assignment_denied", "denied", user_id=g.user.id)
        db.session.commit()
        abort(400, description="Shifokor yoki bemor tanlovi noto‘g‘ri.")
    existing = DoctorPatientAssignment.query.filter_by(
        doctor_id=doctor.id, patient_id=patient.id
    ).first()
    if existing:
        audit(
            "doctor_patient_assignment_denied",
            "denied",
            user_id=patient.id,
            details=f"duplicate_assignment doctor_id={doctor.id}",
        )
        db.session.commit()
        abort(409, description="Bu shifokor-bemor bog‘lanishi allaqachon mavjud.")
    db.session.add(
        DoctorPatientAssignment(doctor_id=doctor.id, patient_id=patient.id)
    )
    audit(
        "doctor_patient_assigned",
        "success",
        user_id=patient.id,
        details=f"doctor_id={doctor.id}",
    )
    db.session.commit()
    flash("Bemor shifokorga biriktirildi.", "success")
    return redirect(url_for("main.admin_users"))


@main_bp.route("/admin/doctor-patients/<int:assignment_id>/delete", methods=["POST"])
@require_roles("platform_admin")
@require_mfa
def remove_doctor_patient(assignment_id):
    assignment = db.session.get(DoctorPatientAssignment, assignment_id)
    if not assignment:
        abort(404)
    patient_id = assignment.patient_id
    doctor_id = assignment.doctor_id
    db.session.delete(assignment)
    audit(
        "doctor_patient_assignment_removed",
        "success",
        user_id=patient_id,
        details=f"doctor_id={doctor_id}",
    )
    db.session.commit()
    flash("Shifokor-bemor biriktiruvi bekor qilindi.", "success")
    return redirect(url_for("main.admin_users"))


@main_bp.route("/admin/users/<int:user_id>/role", methods=["POST"])
@require_roles("platform_admin")
@require_mfa
def update_user_role(user_id):
    target = db.session.get(User, user_id)
    new_role = request.form.get("role", "")
    if not target:
        abort(404)
    if new_role not in ALLOWED_ROLES:
        audit(
            "role_change_denied",
            "denied",
            user_id=target.id,
            details="invalid_domain_role",
        )
        db.session.commit()
        abort(403, description="Faqat bemor, shifokor yoki farmatsevt roli berilishi mumkin.")
    if target.id == g.user.id:
        audit("role_change_denied", "denied", user_id=target.id, details="self_role_change")
        db.session.commit()
        abort(403, description="Administrator o‘z rolini o‘zi o‘zgartira olmaydi.")
    if target.requested_role:
        audit(
            "role_change_denied",
            "denied",
            user_id=target.id,
            details="staff_role_request_requires_approval",
        )
        db.session.commit()
        abort(409, description="Kutilayotgan xodim rolini alohida tasdiqlash kerak.")
    old_role = target.role
    assign_domain_role(target, new_role, assigned_by=g.user.id)
    audit("role_changed", "success", user_id=target.id, details=f"{old_role}->{new_role}")
    db.session.commit()
    flash("Foydalanuvchi roli yangilandi.", "success")
    return redirect(url_for("main.admin_users"))


@main_bp.route("/admin/users/<int:user_id>/approve-role", methods=["POST"])
@require_roles("platform_admin")
@require_mfa
def approve_requested_role(user_id):
    target = db.session.get(User, user_id)
    if not target:
        abort(404)
    requested_role = target.requested_role
    if requested_role not in {"doctor", "pharmacist"}:
        audit(
            "role_approval_denied",
            "denied",
            user_id=target.id,
            details="no_pending_staff_role",
        )
        db.session.commit()
        abort(409, description="Tasdiqlash uchun kutilayotgan rol so‘rovi yo‘q.")
    if target.id == g.user.id:
        audit("role_approval_denied", "denied", user_id=target.id, details="self_approval")
        db.session.commit()
        abort(403, description="Administrator o‘z so‘rovini tasdiqlay olmaydi.")

    assign_domain_role(target, requested_role, assigned_by=g.user.id)
    target.requested_role = None
    target.is_active = True
    audit(
        "role_approved",
        "success",
        user_id=target.id,
        details=f"approved_role={requested_role}",
    )
    db.session.commit()
    flash("Foydalanuvchi roli tasdiqlandi va hisob faollashtirildi.", "success")
    return redirect(url_for("main.admin_users"))


@main_bp.route("/admin/users/<int:user_id>/platform-admin", methods=["POST"])
@require_roles("platform_admin")
@require_mfa
def update_platform_admin(user_id):
    target = db.session.get(User, user_id)
    if not target:
        abort(404)
    if target.id == g.user.id:
        audit("platform_admin_change_denied", "denied", user_id=target.id)
        db.session.commit()
        abort(403, description="Administrator o‘z platforma huquqini o‘zgartira olmaydi.")
    target.is_platform_admin = request.form.get("is_platform_admin") == "true"
    audit(
        "platform_admin_changed",
        "success",
        user_id=target.id,
        details="granted" if target.is_platform_admin else "revoked",
    )
    db.session.commit()
    flash("Platform administrator huquqi yangilandi.", "success")
    return redirect(url_for("main.admin_users"))


@main_bp.route("/admin/users/<int:user_id>/status", methods=["POST"])
@require_roles("platform_admin")
@require_mfa
def update_user_status(user_id):
    target = db.session.get(User, user_id)
    if not target:
        abort(404)
    if target.id == g.user.id:
        audit("user_block_denied", "denied", user_id=target.id, details="self_block")
        db.session.commit()
        abort(403, description="Administrator o‘z hisobini bloklay olmaydi.")
    target.is_active = request.form.get("is_active") == "true"
    if not target.is_active:
        now = utcnow()
        AuthSession.query.filter_by(user_id=target.id, revoked_at=None).update(
            {AuthSession.revoked_at: now}, synchronize_session=False
        )
    audit(
        "user_status_changed",
        "success",
        user_id=target.id,
        details="active" if target.is_active else "blocked",
    )
    db.session.commit()
    flash("Foydalanuvchi holati yangilandi.", "success")
    return redirect(url_for("main.admin_users"))


@main_bp.route("/admin/users/<int:user_id>/phone", methods=["POST"])
@require_roles("platform_admin")
@require_mfa
def link_user_phone(user_id):
    target = db.session.get(User, user_id)
    if not target:
        abort(404)
    phone_number = normalize_uz_phone(request.form.get("phone_number", ""))
    if not phone_number:
        audit("phone_link_denied", "denied", user_id=target.id, details="invalid_phone")
        db.session.commit()
        abort(400, description="O‘zbekiston telefon raqami +998 XX XXX XX XX formatida bo‘lishi kerak.")
    existing = User.query.filter(
        User.phone_number == phone_number,
        User.id != target.id,
    ).first()
    if existing:
        audit("phone_link_denied", "denied", user_id=target.id, details="phone_already_linked")
        db.session.commit()
        abort(409, description="Bu telefon raqami boshqa hisobga biriktirilgan.")

    target.phone_number = phone_number
    audit("phone_linked", "success", user_id=target.id)
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        audit("phone_link_denied", "denied", user_id=target.id, details="phone_conflict")
        db.session.commit()
        abort(409, description="Bu telefon raqami boshqa hisobga biriktirilgan.")
    flash("Telefon raqami foydalanuvchi hisobiga biriktirildi.", "success")
    return redirect(url_for("main.admin_users"))


@main_bp.route("/admin/sessions")
@require_roles("platform_admin")
@require_mfa
def admin_sessions():
    from .security import IDLE_TIMEOUT

    now = utcnow()
    sessions = (
        AuthSession.query.join(User)
        .filter(
            AuthSession.revoked_at.is_(None),
            AuthSession.expires_at > now,
            AuthSession.last_seen_at >= now - IDLE_TIMEOUT,
            User.is_active.is_(True),
        )
        .order_by(AuthSession.last_seen_at.desc())
        .all()
    )
    return render_template("admin_sessions.html", sessions=sessions)


@main_bp.route("/admin/audit")
@require_roles("platform_admin")
@require_mfa
def audit_log():
    from .models import AuditLog

    events = AuditLog.query.order_by(AuditLog.occurred_at.desc()).limit(200).all()
    return render_template("audit_log.html", events=events)
