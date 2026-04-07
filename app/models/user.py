from app import db
from flask_login import UserMixin
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime
import pyotp


class User(UserMixin, db.Model):
    __tablename__ = 'users'

    id            = db.Column(db.Integer, primary_key=True)
    username      = db.Column(db.String(64),  unique=True, nullable=False, index=True)
    email         = db.Column(db.String(128), unique=True, nullable=False)
    full_name     = db.Column(db.String(128), default='')
    password_hash = db.Column(db.String(256), nullable=False)
    role_id       = db.Column(db.Integer, db.ForeignKey('roles.id'), nullable=False)
    is_active     = db.Column(db.Boolean, default=True)

    # MFA
    mfa_enabled   = db.Column(db.Boolean, default=False)
    mfa_secret    = db.Column(db.String(64), nullable=True)

    # Session tracking
    last_login    = db.Column(db.DateTime, nullable=True)
    last_logout   = db.Column(db.DateTime, nullable=True)

    created_at    = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at    = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    logs            = db.relationship('AccessLog',     backref='user', lazy='dynamic')
    sessions        = db.relationship('UserSession',   backref='user', lazy='dynamic', cascade='all, delete-orphan')
    access_requests = db.relationship('AccessRequest', backref='requester', lazy='dynamic',
                                      foreign_keys='AccessRequest.user_id')

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

    def generate_mfa_secret(self):
        self.mfa_secret = pyotp.random_base32()
        return self.mfa_secret

    def get_totp_uri(self):
        return pyotp.totp.TOTP(self.mfa_secret).provisioning_uri(
            name=self.email, issuer_name="RBAC System v2"
        )

    def verify_totp(self, token):
        if not self.mfa_secret:
            return False
        return pyotp.TOTP(self.mfa_secret).verify(token, valid_window=1)

    def has_permission(self, perm_name):
        if not self.role:
            return False
        return self.role.has_permission(perm_name)

    def get_permissions(self):
        if not self.role:
            return []
        return self.role.get_permissions()

    def get_id(self):
        return str(self.id)

    @property
    def initials(self):
        parts = self.full_name.split() if self.full_name else [self.username]
        return ''.join(p[0] for p in parts[:2]).upper()

    def __repr__(self):
        return f'<User {self.username}>'


class UserSession(db.Model):
    __tablename__ = 'user_sessions'

    id         = db.Column(db.Integer, primary_key=True)
    user_id    = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False)
    username   = db.Column(db.String(64), nullable=False)
    role       = db.Column(db.String(32), nullable=False)
    ip_address = db.Column(db.String(45), nullable=True)
    login_at   = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    logout_at  = db.Column(db.DateTime, nullable=True)
    mfa_used   = db.Column(db.Boolean, default=False)

    @property
    def duration(self):
        end = self.logout_at or datetime.utcnow()
        total = int((end - self.login_at).total_seconds())
        suffix = "" if self.logout_at else " (active)"
        if total < 60:   return f"{total}s{suffix}"
        elif total < 3600: return f"{total // 60}m {total % 60}s{suffix}"
        else: return f"{total // 3600}h {(total % 3600) // 60}m{suffix}"

    def to_dict(self):
        return {
            'id':        self.id,
            'username':  self.username,
            'role':      self.role,
            'ip':        self.ip_address or '—',
            'login_at':  self.login_at.strftime('%Y-%m-%d %H:%M:%S'),
            'logout_at': self.logout_at.strftime('%Y-%m-%d %H:%M:%S') if self.logout_at else 'Active',
            'duration':  self.duration,
            'mfa_used':  self.mfa_used,
        }


class AccessLog(db.Model):
    __tablename__ = 'access_logs'

    id         = db.Column(db.Integer, primary_key=True)
    user_id    = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    username   = db.Column(db.String(64),  nullable=True)
    ip_address = db.Column(db.String(45),  nullable=True)
    action     = db.Column(db.String(64),  nullable=False)
    resource   = db.Column(db.String(256), nullable=True)
    status     = db.Column(db.String(16),  nullable=False)
    details    = db.Column(db.String(512), nullable=True)
    timestamp  = db.Column(db.DateTime,   default=datetime.utcnow, index=True)

    def to_dict(self):
        return {
            'id': self.id, 'username': self.username or '—',
            'ip_address': self.ip_address or '—', 'action': self.action,
            'resource': self.resource or '—', 'status': self.status,
            'details': self.details or '', 'timestamp': self.timestamp.strftime('%Y-%m-%d %H:%M:%S'),
        }


class AccessRequest(db.Model):
    __tablename__ = 'access_requests'

    id          = db.Column(db.Integer, primary_key=True)
    user_id     = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    permission  = db.Column(db.String(64), nullable=False)
    reason      = db.Column(db.String(512), nullable=False)
    status      = db.Column(db.String(16), default='pending')
    reviewed_by = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True)
    reviewed_at = db.Column(db.DateTime, nullable=True)
    created_at  = db.Column(db.DateTime, default=datetime.utcnow)

    reviewer = db.relationship('User', foreign_keys=[reviewed_by])
