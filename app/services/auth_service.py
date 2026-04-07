from datetime import datetime
from flask import request, session
from flask_login import login_user, logout_user
from flask_jwt_extended import create_access_token

from app import db
from app.models.user import User, UserSession
from app.services.log_service import log_action


def authenticate(username: str, password: str, remember: bool = False):
    """
    Step 1 of login: validate credentials only.
    Returns (user, error). If user.mfa_enabled, caller must do MFA step next.
    Does NOT call login_user() yet — that happens after MFA passes.
    """
    user = User.query.filter_by(username=username).first()
    ip   = request.remote_addr

    if not user or not user.check_password(password):
        log_action(username=username, action='login', status='FAILED',
                   resource='/auth/login', details='Invalid credentials', ip=ip)
        return None, 'Invalid username or password.'

    if not user.is_active:
        log_action(username=username, action='login', status='FAILED',
                   resource='/auth/login', details='Account suspended', ip=ip)
        return None, 'Account suspended. Contact an administrator.'

    return user, None


def complete_login(user, remember=False, mfa_used=False):
    """
    Step 2: called after credentials (and optionally MFA) pass.
    Creates a UserSession record and calls login_user().
    """
    ip = request.remote_addr
    now = datetime.utcnow()

    user.last_login = now
    db.session.add(user)

    # Create session record
    sess = UserSession(
        user_id=user.id,
        username=user.username,
        role=user.role.name,
        ip_address=ip,
        login_at=now,
        mfa_used=mfa_used,
    )
    db.session.add(sess)
    db.session.commit()

    # Store session ID so we can close it on logout
    session['rbac_session_id'] = sess.id

    login_user(user, remember=remember)
    log_action(user_id=user.id, username=user.username, action='login',
               status='SUCCESS', resource='/auth/login',
               details=f'MFA: {"yes" if mfa_used else "no"}', ip=ip)


def logout(user):
    """Close the UserSession record and call logout_user()."""
    ip  = request.remote_addr
    now = datetime.utcnow()

    user.last_logout = now
    db.session.add(user)

    # Close open session record
    sess_id = session.get('rbac_session_id')
    if sess_id:
        sess = UserSession.query.get(sess_id)
        if sess and not sess.logout_at:
            sess.logout_at = now
            db.session.add(sess)

    db.session.commit()

    log_action(user_id=user.id, username=user.username, action='logout',
               status='SUCCESS', resource='/auth/logout', ip=ip)
    logout_user()


def generate_jwt(user) -> str:
    return create_access_token(
        identity=user.username,
        additional_claims={'role': user.role.name, 'permissions': user.get_permissions()}
    )


def change_password(user, current_pw: str, new_pw: str):
    if not user.check_password(current_pw):
        return False, 'Current password is incorrect.'
    user.set_password(new_pw)
    db.session.commit()
    log_action(user_id=user.id, username=user.username, action='change_password',
               status='SUCCESS', resource='/user/profile', ip=request.remote_addr)
    return True, 'Password changed successfully.'
