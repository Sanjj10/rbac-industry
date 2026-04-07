from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager
from flask_wtf.csrf import CSRFProtect
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_jwt_extended import JWTManager

from config import config

db      = SQLAlchemy()
login_m = LoginManager()
csrf    = CSRFProtect()
limiter = Limiter(key_func=get_remote_address)
jwt     = JWTManager()


def create_app(env='default'):
    app = Flask(__name__, template_folder='templates', static_folder='static')
    app.config.from_object(config[env])

    # ── Extensions ───────────────────────────────────────────────
    db.init_app(app)
    login_m.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)
    jwt.init_app(app)

    login_m.login_view        = 'auth.login'
    login_m.login_message     = 'Please sign in to continue.'
    login_m.login_message_category = 'warning'

    # ── Blueprints ────────────────────────────────────────────────
    from app.routes.auth    import auth_bp
    from app.routes.admin   import admin_bp
    from app.routes.manager import manager_bp
    from app.routes.user    import user_bp
    from app.routes.api     import api_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(admin_bp,   url_prefix='/admin')
    app.register_blueprint(manager_bp, url_prefix='/manager')
    app.register_blueprint(user_bp,    url_prefix='/user')
    app.register_blueprint(api_bp,     url_prefix='/api/v1')

    # ── DB + seed ─────────────────────────────────────────────────
    with app.app_context():
        db.create_all()
        _seed(app)

    # ── User loader + context processors ─────────────────────────
    from app.utils import load_user, inject_pending_count  # noqa: F401
    app.context_processor(inject_pending_count)

    # ── Error handlers ────────────────────────────────────────────
    from app.routes.errors import register_errors
    register_errors(app)

    return app


def _seed(app):
    from app.models.role        import Role, Permission, RolePermission
    from app.models.user        import User

    # Permissions
    all_perms = [
        'view_dashboard', 'view_users', 'add_user', 'edit_user',
        'delete_user', 'view_logs', 'export_logs', 'view_permissions',
        'manage_roles', 'view_own_profile', 'change_own_password',
        'request_access', 'view_analytics', 'approve_requests',
    ]
    for pname in all_perms:
        if not Permission.query.filter_by(name=pname).first():
            db.session.add(Permission(name=pname))
    db.session.flush()

    def get_perms(*names):
        return [Permission.query.filter_by(name=n).first() for n in names if Permission.query.filter_by(name=n).first()]

    # Roles
    role_map = {
        'admin': all_perms,
        'manager': [
            'view_dashboard','view_users','edit_user','view_logs',
            'view_permissions','view_analytics','view_own_profile',
            'change_own_password',
        ],
        'user': [
            'view_dashboard','view_own_profile',
            'change_own_password','request_access',
        ],
    }
    for rname, pnames in role_map.items():
        role = Role.query.filter_by(name=rname).first()
        if not role:
            role = Role(name=rname, description=f'{rname.capitalize()} role')
            db.session.add(role)
            db.session.flush()
            for pname in pnames:
                perm = Permission.query.filter_by(name=pname).first()
                if perm:
                    db.session.add(RolePermission(role_id=role.id, permission_id=perm.id))

    db.session.commit()

    # Users
    seed_users = [
        ('sanjay',  'Sanjay Kumar',    'admin123',   'admin',   'sanjay@rbac.dev'),
        ('priya',   'Priya Mehta',     'manager123', 'manager', 'priya@rbac.dev'),
        ('rahul',   'Rahul Sharma',    'user123',    'user',    'rahul@rbac.dev'),
        ('divya',   'Divya Singh',     'user123',    'user',    'divya@rbac.dev'),
    ]
    for uname, full, pw, rname, email in seed_users:
        if not User.query.filter_by(username=uname).first():
            role = Role.query.filter_by(name=rname).first()
            u = User(username=uname, full_name=full, email=email, role_id=role.id)
            u.set_password(pw)
            db.session.add(u)
    db.session.commit()
