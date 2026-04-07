import re
import bleach


def sanitize_input(text: str, max_length: int = 256) -> str:
    """Strip HTML tags and trim to max_length."""
    cleaned = bleach.clean(str(text), tags=[], strip=True)
    return cleaned[:max_length].strip()


def is_valid_username(username: str) -> bool:
    """Alphanumeric + underscore, 3–32 chars."""
    return bool(re.match(r'^[a-zA-Z0-9_]{3,32}$', username))


def is_valid_email(email: str) -> bool:
    return bool(re.match(r'^[^@\s]+@[^@\s]+\.[^@\s]+$', email))


def is_strong_password(password: str) -> tuple[bool, str]:
    """Return (ok, reason)."""
    if len(password) < 8:
        return False, 'Password must be at least 8 characters.'
    if not re.search(r'[A-Z]', password):
        return False, 'Password must contain at least one uppercase letter.'
    if not re.search(r'[0-9]', password):
        return False, 'Password must contain at least one number.'
    return True, ''


ALLOWED_ROLES = {'admin', 'manager', 'user'}

def validate_role(role_name: str) -> bool:
    return role_name in ALLOWED_ROLES
