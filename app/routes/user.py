from flask import Blueprint, render_template, redirect, url_for, request, flash, abort
from flask_login import login_required, current_user

from app import db
from app.models.user import AccessLog, AccessRequest
from app.services.auth_service import change_password
from app.services.log_service import log_action
from app.utils.security import sanitize_input, is_strong_password

user_bp = Blueprint('user', __name__)


@user_bp.before_request
@login_required
def require_login():
    pass


@user_bp.route('/dashboard')
def dashboard():
    own_logs = AccessLog.query.filter_by(user_id=current_user.id)\
                              .order_by(AccessLog.id.desc()).limit(5).all()
    return render_template('user/dashboard.html', own_logs=own_logs)


@user_bp.route('/profile')
def profile():
    own_logs = AccessLog.query.filter_by(user_id=current_user.id)\
                              .order_by(AccessLog.id.desc()).limit(20).all()
    my_requests = AccessRequest.query.filter_by(user_id=current_user.id)\
                                     .order_by(AccessRequest.created_at.desc()).all()
    return render_template('user/profile.html', own_logs=own_logs, my_requests=my_requests)


@user_bp.route('/profile/change-password', methods=['POST'])
def change_password_view():
    current_pw = request.form.get('current_password', '')
    new_pw     = request.form.get('new_password', '')
    ok, reason = is_strong_password(new_pw)
    if not ok:
        flash(reason, 'danger')
        return redirect(url_for('user.profile'))
    success, msg = change_password(current_user, current_pw, new_pw)
    flash(msg, 'success' if success else 'danger')
    return redirect(url_for('user.profile'))


@user_bp.route('/request-access', methods=['POST'])
def request_access():
    permission = sanitize_input(request.form.get('permission', ''))
    reason     = sanitize_input(request.form.get('reason', ''), max_length=512)
    if not permission or not reason:
        flash('Permission and reason are required.', 'danger')
        return redirect(url_for('user.profile'))

    # Prevent duplicate pending request
    existing = AccessRequest.query.filter_by(
        user_id=current_user.id, permission=permission, status='pending'
    ).first()
    if existing:
        flash('You already have a pending request for that permission.', 'warning')
        return redirect(url_for('user.profile'))

    req = AccessRequest(user_id=current_user.id, permission=permission, reason=reason)
    db.session.add(req)
    db.session.commit()
    log_action(current_user.id, current_user.username, 'request_access', '/user/request-access', 'SUCCESS',
               details=f'Requested: {permission}', ip=request.remote_addr)
    flash('Access request submitted. An admin will review it shortly.', 'success')
    return redirect(url_for('user.profile'))
