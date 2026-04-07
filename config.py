import os
from datetime import timedelta

BASE_DIR = os.path.abspath(os.path.dirname(__file__))

class Config:
    # ── Core ─────────────────────────────────────────────────────
    SECRET_KEY              = os.environ.get('SECRET_KEY', 'dev-secret-change-in-prod-!!!')
    DEBUG                   = False
    TESTING                 = False

    # ── Database ─────────────────────────────────────────────────
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        'DATABASE_URL',
        f"sqlite:///{os.path.join(BASE_DIR, 'instance', 'rbac.db')}"
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # ── Session / Cookie security ─────────────────────────────────
    SESSION_COOKIE_HTTPONLY  = True
    SESSION_COOKIE_SAMESITE  = 'Lax'
    PERMANENT_SESSION_LIFETIME = timedelta(hours=8)

    # ── CSRF ──────────────────────────────────────────────────────
    WTF_CSRF_ENABLED         = True
    WTF_CSRF_TIME_LIMIT      = 3600

    # ── JWT ───────────────────────────────────────────────────────
    JWT_SECRET_KEY           = os.environ.get('JWT_SECRET_KEY', 'jwt-secret-change-in-prod')
    JWT_ACCESS_TOKEN_EXPIRES = timedelta(hours=1)

    # ── Rate limiting ─────────────────────────────────────────────
    RATELIMIT_DEFAULT        = "200 per day;50 per hour"
    RATELIMIT_STORAGE_URI    = "memory://"

class DevelopmentConfig(Config):
    DEBUG                   = True
    SESSION_COOKIE_SECURE   = False   # No HTTPS in dev

class ProductionConfig(Config):
    SESSION_COOKIE_SECURE   = True    # HTTPS only

config = {
    'development': DevelopmentConfig,
    'production':  ProductionConfig,
    'default':     DevelopmentConfig,
}
