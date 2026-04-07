from app import login_m
from app.models.user import User
from app.models.user import AccessRequest


@login_m.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))


def inject_pending_count():
    """Context processor — makes pending_count available in all templates."""
    from flask_login import current_user
    try:
        if current_user.is_authenticated and current_user.role.name == 'admin':
            return {'pending_count': AccessRequest.query.filter_by(status='pending').count()}
    except Exception:
        pass
    return {'pending_count': 0}
