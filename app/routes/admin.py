import csv
import io
from datetime import datetime

from flask import (Blueprint, render_template, redirect, url_for,
                   request, flash, abort, Response)
from flask_login import login_required, current_user

from app import db, limiter
from app.models.user import User, AccessLog, AccessRequest
from app.models.role import Role, Permission, RolePermission
from app.services.log_service import log_action, get_logs, get_stats
from app.utils.decorators import permission_required, active_required
from app.utils.security import (sanitize_input, is_valid_username,
                                 is_valid_email, is_strong_password)

admin_bp = Blueprint('admin', __name__)


# ── Loader ────────────────────────────────────────────────────────────────────

@admin_bp.before_request
@login_required
def require_admin():
    if not current_user.is_authenticated or current_user.role.name != 'admin':
        abort(403)


# ── Dashboard ─────────────────────────────────────────────────────────────────

@admin_bp.route('/dashboard')
def dashboard():
    stats = get_stats()
    stats['total_users']    = User.query.count()
    stats['active_users']   = User.query.filter_by(is_active=True).count()
    stats['pending_requests'] = AccessRequest.query.filter_by(status='pending').count()

    recent_logs = AccessLog.query.order_by(AccessLog.id.desc()).limit(8).all()

    # Analytics: logins per role
    role_counts = {}
    for role in Role.query.all():
        role_counts[role.name] = User.query.filter_by(role_id=role.id).count()

    log_action(current_user.id, current_user.username, 'view_dashboard', '/admin/dashboard', 'SUCCESS', ip=request.remote_addr)
    return render_template('admin/dashboard.html',
                           stats=stats,
                           recent_logs=recent_logs,
                           role_counts=role_counts)


# ── User Management ───────────────────────────────────────────────────────────

@admin_bp.route('/users')
@permission_required('view_users')
def users():
    all_users = User.query.join(Role).order_by(User.id).all()
    roles     = Role.query.all()
    log_action(current_user.id, current_user.username, 'view_users', '/admin/users', 'SUCCESS', ip=request.remote_addr)
    return render_template('admin/users.html', users=all_users, roles=roles)


@admin_bp.route('/users/add', methods=['POST'])
@permission_required('add_user')
@limiter.limit("20 per hour")
def add_user():
    full_name = sanitize_input(request.form.get('full_name', ''))
    username  = sanitize_input(request.form.get('username', ''))
    email     = sanitize_input(request.form.get('email', ''))
    password  = request.form.get('password', '')
    role_name = request.form.get('role', 'user')

    if not is_valid_username(username):
        flash('Username must be 3–32 alphanumeric characters.', 'danger'); return redirect(url_for('admin.users'))
    if not is_valid_email(email):
        flash('Invalid email address.', 'danger'); return redirect(url_for('admin.users'))
    ok, reason = is_strong_password(password)
    if not ok:
        flash(reason, 'danger'); return redirect(url_for('admin.users'))
    if User.query.filter_by(username=username).first():
        flash('Username already exists.', 'danger'); return redirect(url_for('admin.users'))
    if User.query.filter_by(email=email).first():
        flash('Email already in use.', 'danger'); return redirect(url_for('admin.users'))

    role = Role.query.filter_by(name=role_name).first()
    if not role:
        flash('Invalid role.', 'danger'); return redirect(url_for('admin.users'))

    u = User(username=username, full_name=full_name, email=email, role_id=role.id)
    u.set_password(password)
    db.session.add(u)
    db.session.commit()

    log_action(current_user.id, current_user.username, 'add_user', f'/admin/users', 'SUCCESS',
               details=f'Created user {username} with role {role_name}', ip=request.remote_addr)
    flash(f'User "{username}" created successfully.', 'success')
    return redirect(url_for('admin.users'))


@admin_bp.route('/users/<int:uid>/edit', methods=['POST'])
@permission_required('edit_user')
def edit_user(uid):
    user = User.query.get_or_404(uid)
    full_name = sanitize_input(request.form.get('full_name', user.full_name))
    email     = sanitize_input(request.form.get('email', user.email))
    role_name = request.form.get('role', user.role.name)
    is_active = request.form.get('is_active') == 'on'

    if not is_valid_email(email):
        flash('Invalid email.', 'danger'); return redirect(url_for('admin.users'))

    existing = User.query.filter_by(email=email).first()
    if existing and existing.id != uid:
        flash('Email already in use.', 'danger'); return redirect(url_for('admin.users'))

    role = Role.query.filter_by(name=role_name).first()
    if not role:
        flash('Invalid role.', 'danger'); return redirect(url_for('admin.users'))

    user.full_name = full_name
    user.email     = email
    user.role_id   = role.id
    user.is_active = is_active
    db.session.commit()

    log_action(current_user.id, current_user.username, 'edit_user', f'/admin/users/{uid}', 'SUCCESS',
               details=f'Updated user {user.username}', ip=request.remote_addr)
    flash(f'User "{user.username}" updated.', 'success')
    return redirect(url_for('admin.users'))


@admin_bp.route('/users/<int:uid>/delete', methods=['POST'])
@permission_required('delete_user')
def delete_user(uid):
    if uid == current_user.id:
        flash('You cannot delete your own account.', 'danger')
        return redirect(url_for('admin.users'))
    user = User.query.get_or_404(uid)
    uname = user.username
    db.session.delete(user)
    db.session.commit()
    log_action(current_user.id, current_user.username, 'delete_user', f'/admin/users/{uid}', 'SUCCESS',
               details=f'Deleted user {uname}', ip=request.remote_addr)
    flash(f'User "{uname}" permanently deleted.', 'success')
    return redirect(url_for('admin.users'))


@admin_bp.route('/users/<int:uid>/toggle', methods=['POST'])
@permission_required('edit_user')
def toggle_user(uid):
    if uid == current_user.id:
        flash('You cannot suspend your own account.', 'danger')
        return redirect(url_for('admin.users'))
    user = User.query.get_or_404(uid)
    user.is_active = not user.is_active
    db.session.commit()
    status_text = 'activated' if user.is_active else 'suspended'
    log_action(current_user.id, current_user.username, 'toggle_user', f'/admin/users/{uid}', 'SUCCESS',
               details=f'User {user.username} {status_text}', ip=request.remote_addr)
    flash(f'User "{user.username}" {status_text}.', 'success')
    return redirect(url_for('admin.users'))


# ── Access Logs ───────────────────────────────────────────────────────────────

@admin_bp.route('/logs')
@permission_required('view_logs')
def logs():
    status_filter = request.args.get('status', 'ALL')
    user_filter   = request.args.get('user', '').strip()
    all_logs      = get_logs(status_filter, user_filter, limit=200)
    log_action(current_user.id, current_user.username, 'view_logs', '/admin/logs', 'SUCCESS', ip=request.remote_addr)
    return render_template('admin/logs.html', logs=all_logs,
                           filter_status=status_filter, filter_user=user_filter)


@admin_bp.route('/logs/export')
@permission_required('export_logs')
def export_logs():
    status_filter = request.args.get('status', 'ALL')
    user_filter   = request.args.get('user', '').strip()
    all_logs      = get_logs(status_filter, user_filter, limit=10000)

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(['ID', 'Timestamp', 'Username', 'IP Address', 'Action', 'Resource', 'Status', 'Details'])
    for lg in all_logs:
        writer.writerow([lg.id, lg.timestamp, lg.username, lg.ip_address,
                         lg.action, lg.resource, lg.status, lg.details])

    log_action(current_user.id, current_user.username, 'export_logs', '/admin/logs/export', 'SUCCESS',
               details=f'Exported {len(all_logs)} log entries', ip=request.remote_addr)

    return Response(
        output.getvalue(),
        mimetype='text/csv',
        headers={'Content-Disposition': f'attachment; filename=access_logs_{datetime.utcnow().strftime("%Y%m%d_%H%M%S")}.csv'}
    )


# ── Permissions ───────────────────────────────────────────────────────────────

@admin_bp.route('/permissions')
@permission_required('view_permissions')
def permissions():
    roles = Role.query.all()
    all_perms = Permission.query.order_by(Permission.name).all()
    log_action(current_user.id, current_user.username, 'view_permissions', '/admin/permissions', 'SUCCESS', ip=request.remote_addr)
    return render_template('admin/permissions.html', roles=roles, all_perms=all_perms)


@admin_bp.route('/permissions/toggle', methods=['POST'])
@permission_required('manage_roles')
def toggle_permission():
    role_id  = request.form.get('role_id', type=int)
    perm_name = request.form.get('permission', '')
    role = Role.query.get_or_404(role_id)
    perm = Permission.query.filter_by(name=perm_name).first_or_404()

    existing = RolePermission.query.filter_by(role_id=role.id, permission_id=perm.id).first()
    if existing:
        db.session.delete(existing)
        action_detail = f'Removed {perm_name} from {role.name}'
    else:
        db.session.add(RolePermission(role_id=role.id, permission_id=perm.id))
        action_detail = f'Added {perm_name} to {role.name}'
    db.session.commit()

    log_action(current_user.id, current_user.username, 'manage_roles', '/admin/permissions', 'SUCCESS',
               details=action_detail, ip=request.remote_addr)
    flash(action_detail + '.', 'success')
    return redirect(url_for('admin.permissions'))


# ── Access Requests ───────────────────────────────────────────────────────────

@admin_bp.route('/requests')
@permission_required('approve_requests')
def requests_view():
    pending  = AccessRequest.query.filter_by(status='pending').order_by(AccessRequest.created_at.desc()).all()
    resolved = AccessRequest.query.filter(AccessRequest.status != 'pending').order_by(AccessRequest.created_at.desc()).limit(20).all()
    return render_template('admin/requests.html', pending=pending, resolved=resolved)


@admin_bp.route('/requests/<int:rid>/review', methods=['POST'])
@permission_required('approve_requests')
def review_request(rid):
    req    = AccessRequest.query.get_or_404(rid)
    action = request.form.get('action')  # 'approve' or 'reject'
    if action not in ('approve', 'reject'):
        abort(400)

    req.status      = 'approved' if action == 'approve' else 'rejected'
    req.reviewed_by = current_user.id
    req.reviewed_at = datetime.utcnow()

    if action == 'approve':
        role = req.requester.role
        role.add_permission(req.permission)

    db.session.commit()
    log_action(current_user.id, current_user.username, f'{action}_request', '/admin/requests', 'SUCCESS',
               details=f'{action.capitalize()}d {req.permission} for {req.requester.username}', ip=request.remote_addr)
    flash(f'Request {req.status}.', 'success')
    return redirect(url_for('admin.requests_view'))


# ── Session History ────────────────────────────────────────────────────────────

@admin_bp.route('/sessions')
@permission_required('view_logs')
def sessions():
    from app.models.user import UserSession
    filter_user = request.args.get('user', '').strip()
    filter_role = request.args.get('role', 'ALL')

    query = UserSession.query
    if filter_user:
        query = query.filter(UserSession.username.ilike(f'%{filter_user}%'))
    if filter_role != 'ALL':
        query = query.filter_by(role=filter_role)

    all_sessions = query.order_by(UserSession.id.desc()).limit(200).all()

    # Stats
    from app.models.role import Role
    roles = Role.query.all()
    active_count  = UserSession.query.filter_by(logout_at=None).count()
    total_count   = UserSession.query.count()

    log_action(current_user.id, current_user.username, 'view_sessions',
               '/admin/sessions', 'SUCCESS', ip=request.remote_addr)
    return render_template('admin/sessions.html',
                           sessions=all_sessions,
                           active_count=active_count,
                           total_count=total_count,
                           roles=roles,
                           filter_user=filter_user,
                           filter_role=filter_role)
