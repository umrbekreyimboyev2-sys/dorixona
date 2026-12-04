from datetime import datetime, timezone

from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import CheckConstraint, UniqueConstraint

db = SQLAlchemy()


def utcnow():
    return datetime.now(timezone.utc)


class Role(db.Model):
    __table_args__ = (
        CheckConstraint(
            "name IN ('patient', 'doctor', 'pharmacist')",
            name="ck_role_domain_name",
        ),
    )

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(20), unique=True, nullable=False)
    description = db.Column(db.String(160), nullable=False, default="")


class User(db.Model):
    __table_args__ = (
        CheckConstraint(
            "role IN ('patient', 'doctor', 'pharmacist')",
            name="ck_user_domain_role",
        ),
    )

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(254), unique=True, nullable=True, index=True)
    phone_number = db.Column(db.String(16), unique=True, index=True)
    recovery_email = db.Column(db.String(254))
    requested_role = db.Column(db.String(20))
    password_hash = db.Column(db.String(255))
    role = db.Column(db.String(20), nullable=False, default="patient")
    is_platform_admin = db.Column(db.Boolean, nullable=False, default=False)
    must_change_password = db.Column(db.Boolean, nullable=False, default=False)
    google_sub = db.Column(db.String(255), unique=True)
    email_verified = db.Column(db.Boolean, nullable=False, default=False)
    is_active = db.Column(db.Boolean, nullable=False, default=True)
    failed_logins = db.Column(db.Integer, nullable=False, default=0)
    locked_until = db.Column(db.DateTime(timezone=True))
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)

    user_roles = db.relationship(
        "UserRole",
        back_populates="user",
        foreign_keys="UserRole.user_id",
        uselist=False,
    )
    two_factor = db.relationship(
        "TwoFactor",
        back_populates="user",
        uselist=False,
        cascade="all, delete-orphan",
    )

    @property
    def totp_secret(self):
        return self.two_factor.secret if self.two_factor else None

    @totp_secret.setter
    def totp_secret(self, value):
        if self.two_factor is None:
            if value is not None:
                self.two_factor = TwoFactor(secret=value)
        else:
            self.two_factor.secret = value

    @property
    def totp_enabled(self):
        return bool(self.two_factor and self.two_factor.enabled)

    @totp_enabled.setter
    def totp_enabled(self, value):
        if self.two_factor is None:
            if value:
                self.two_factor = TwoFactor(enabled=True)
        else:
            self.two_factor.enabled = bool(value)


class TwoFactor(db.Model):
    __tablename__ = "two_factor"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(
        db.Integer, db.ForeignKey("user.id"), nullable=False, unique=True, index=True
    )
    secret = db.Column(db.String(64))
    enabled = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)

    user = db.relationship("User", back_populates="two_factor")


class UserRole(db.Model):
    __tablename__ = "user_roles"

    __table_args__ = (
        UniqueConstraint("user_id", name="uq_user_roles_single_domain_role"),
    )

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
    role_id = db.Column(db.Integer, db.ForeignKey("role.id"), nullable=False, index=True)
    assigned_by = db.Column(db.Integer, db.ForeignKey("user.id"))
    assigned_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)

    user = db.relationship("User", foreign_keys=[user_id], back_populates="user_roles")
    role = db.relationship("Role")


class AuthSession(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    token_hash = db.Column(db.String(64), unique=True, nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    last_seen_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=False)
    revoked_at = db.Column(db.DateTime(timezone=True))

    user = db.relationship("User")


class BackupCode(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
    code_hash = db.Column(db.String(255), nullable=False)
    used_at = db.Column(db.DateTime(timezone=True))


class PasswordReset(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
    token_hash = db.Column(db.String(64), unique=True, nullable=False, index=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=False)
    used_at = db.Column(db.DateTime(timezone=True))

    user = db.relationship("User")


class Prescription(db.Model):
    __table_args__ = (
        CheckConstraint(
            "status IN ('active', 'dispensed')",
            name="ck_prescription_status",
        ),
    )

    id = db.Column(db.Integer, primary_key=True)
    patient_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
    doctor_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
    medicine = db.Column(db.String(160), nullable=False)
    dosage = db.Column(db.String(160), nullable=False)
    instructions = db.Column(db.String(1000), nullable=False, default="")
    status = db.Column(db.String(20), nullable=False, default="active")
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    dispensed_at = db.Column(db.DateTime(timezone=True))
    dispensed_by = db.Column(db.Integer, db.ForeignKey("user.id"))
    cancelled_at = db.Column(db.DateTime(timezone=True))
    cancellation_reason = db.Column(db.String(500), nullable=False, default="")

    patient = db.relationship("User", foreign_keys=[patient_id])
    doctor = db.relationship("User", foreign_keys=[doctor_id])
    pharmacist = db.relationship("User", foreign_keys=[dispensed_by])
    dispense_event = db.relationship(
        "PrescriptionDispense", back_populates="prescription", uselist=False
    )


class DoctorPatientAssignment(db.Model):
    __table_args__ = (
        UniqueConstraint("doctor_id", "patient_id", name="uq_doctor_patient_assignment"),
    )

    id = db.Column(db.Integer, primary_key=True)
    doctor_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
    patient_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)

    doctor = db.relationship("User", foreign_keys=[doctor_id])
    patient = db.relationship("User", foreign_keys=[patient_id])


class PrescriptionDispense(db.Model):
    __table_args__ = (
        UniqueConstraint("prescription_id", name="uq_prescription_dispense_once"),
    )

    id = db.Column(db.Integer, primary_key=True)
    prescription_id = db.Column(
        db.Integer, db.ForeignKey("prescription.id"), nullable=False, index=True
    )
    dispensed_by = db.Column(db.Integer, db.ForeignKey("user.id"))
    dispensed_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)

    prescription = db.relationship("Prescription", back_populates="dispense_event")
    pharmacist = db.relationship("User")


class AuditLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    occurred_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), index=True)
    actor_id = db.Column(db.Integer, db.ForeignKey("user.id"), index=True)
    ip_address = db.Column(db.String(45), nullable=False)
    event = db.Column(db.String(80), nullable=False, index=True)
    result = db.Column(db.String(20), nullable=False)
    details = db.Column(db.String(500), nullable=False, default="")
