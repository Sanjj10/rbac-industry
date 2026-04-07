from datetime import datetime
from app import db
from app.models.user import AccessLog


def log_action(
    username: str,
    action: str,
    status: str,
    user_id: int = None,
    resource: str = None,
    details: str = None,
    ip: str = None,
):
    """
    Central logging function. Call from every route that matters.
    status: 'SUCCESS' | 'DENIED' | 'FAILED' | 'WARNING'
    """
    entry = AccessLog(
        user_id    = user_id,
        username   = username,
        ip_address = ip,
        action     = action,
        resource   = resource,
        status     = status,
        details    = details,
        timestamp  = datetime.utcnow(),
    )
    db.session.add(entry)
    try:
        db.session.commit()
    except Exception:
        db.session.rollback()


def get_logs(status_filter=None, user_filter=None, limit=200):
    query = AccessLog.query
    if status_filter and status_filter != 'ALL':
        query = query.filter_by(status=status_filter)
    if user_filter:
        query = query.filter(AccessLog.username.ilike(f'%{user_filter}%'))
    return query.order_by(AccessLog.id.desc()).limit(limit).all()


def get_stats():
    total_logins  = AccessLog.query.filter_by(action='login', status='SUCCESS').count()
    failed_logins = AccessLog.query.filter_by(action='login', status='FAILED').count()
    denied_count  = AccessLog.query.filter_by(status='DENIED').count()
    return {
        'total_logins':  total_logins,
        'failed_logins': failed_logins,
        'denied_count':  denied_count,
    }
