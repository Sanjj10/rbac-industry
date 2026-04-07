from flask import Blueprint, render_template, redirect, url_for, request, flash, abort
from flask_login import login_required, current_user

from app.models.user import User, AccessLog
from app.models.role import Role
from app.services.log_service import log_action, get_logs, get_stats
from app.utils.decorators import permission_required

manager_bp = Blueprint('manager', __name__)


@manager_bp.before_request
@login_required
def require_manager():
    if current_user.role.name not in ('admin', 'manager'):
        abort(403)


@manager_bp.route('/dashboard')
def dashboard():
    stats = get_stats()
    stats['total_users']  = User.query.count()
    stats['active_users'] = User.query.filter_by(is_active=True).count()
    recent_logs = AccessLog.query.order_by(AccessLog.id.desc()).limit(6).all()
    log_action(current_user.id, current_user.username, 'view_dashboard', '/manager/dashboard', 'SUCCESS', ip=request.remote_addr)
    return render_template('manager/dashboard.html', stats=stats, recent_logs=recent_logs)


@manager_bp.route('/users')
@permission_required('view_users')
def users():
    all_users = User.query.join(Role).order_by(User.id).all()
    log_action(current_user.id, current_user.username, 'view_users', '/manager/users', 'SUCCESS', ip=request.remote_addr)
    return render_template('manager/users.html', users=all_users)


@manager_bp.route('/logs')
@permission_required('view_logs')
def logs():
    status_filter = request.args.get('status', 'ALL')
    user_filter   = request.args.get('user', '').strip()
    all_logs      = get_logs(status_filter, user_filter, limit=100)
    log_action(current_user.id, current_user.username, 'view_logs', '/manager/logs', 'SUCCESS', ip=request.remote_addr)
    return render_template('manager/logs.html', logs=all_logs,
                           filter_status=status_filter, filter_user=user_filter)


@manager_bp.route('/permissions')
@permission_required('view_permissions')
def permissions():
    from app.models.role import Role, Permission
    roles     = Role.query.all()
    all_perms = Permission.query.order_by(Permission.name).all()
    return render_template('manager/permissions.html', roles=roles, all_perms=all_perms)
