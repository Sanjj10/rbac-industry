from functools import wraps
from flask import abort, flash, redirect, url_for, request
from flask_login import current_user

from app.services.log_service import log_action


def permission_required(perm_name: str):
    """
    Decorator that checks if the logged-in user has a specific permission.
    Logs every denied attempt.
    """
    def decorator(f):
        @wraps(f)
        def wrapped(*args, **kwargs):
            if not current_user.is_authenticated:
                return redirect(url_for('auth.login'))
            if not current_user.has_permission(perm_name):
                log_action(
                    user_id=current_user.id,
                    username=current_user.username,
                    action=perm_name,
                    resource=request.path,
                    status='DENIED',
                    details=f'Missing permission: {perm_name}',
                    ip=request.remote_addr,
                )
                abort(403)
            return f(*args, **kwargs)
        return wrapped
    return decorator


def role_required(*role_names):
    """
    Decorator that restricts access to one or more named roles.
    """
    def decorator(f):
        @wraps(f)
        def wrapped(*args, **kwargs):
            if not current_user.is_authenticated:
                return redirect(url_for('auth.login'))
            if current_user.role.name not in role_names:
                log_action(
                    user_id=current_user.id,
                    username=current_user.username,
                    action=f.__name__,
                    resource=request.path,
                    status='DENIED',
                    details=f'Role {current_user.role.name} not in {role_names}',
                    ip=request.remote_addr,
                )
                abort(403)
            return f(*args, **kwargs)
        return wrapped
    return decorator


def active_required(f):
    """Block inactive / suspended accounts."""
    @wraps(f)
    def wrapped(*args, **kwargs):
        if not current_user.is_authenticated:
            return redirect(url_for('auth.login'))
        if not current_user.is_active:
            flash('Your account has been suspended. Contact an administrator.', 'danger')
            return redirect(url_for('auth.logout'))
        return f(*args, **kwargs)
    return wrapped
