import io, base64
import qrcode
from flask import (Blueprint, render_template, redirect, url_for,
                   request, flash, session, jsonify, make_response)
from flask_login import current_user, login_required

from app import limiter, db
from app.services.auth_service import authenticate, complete_login, logout, generate_jwt

auth_bp = Blueprint('auth', __name__, url_prefix='/auth')


# ── Index ─────────────────────────────────────────────────────────────────────
@auth_bp.route('/')
def index():
    if current_user.is_authenticated:
        return _redirect_by_role(current_user)
    return redirect(url_for('auth.login'))


# ── Login: Step 1 — credentials ───────────────────────────────────────────────
@auth_bp.route('/login', methods=['GET', 'POST'])
@limiter.limit("10 per minute")
def login():
    if current_user.is_authenticated:
        return _redirect_by_role(current_user)

    error = None
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()
        remember = bool(request.form.get('remember'))

        user, err = authenticate(username, password, remember)
        if err:
            error = err
        else:
            if user.mfa_enabled:
                # Store pending user in session — MFA step next
                session['mfa_pending_user_id'] = user.id
                session['mfa_pending_remember'] = remember
                return redirect(url_for('auth.mfa_verify'))
            else:
                complete_login(user, remember=remember, mfa_used=False)
                return _redirect_by_role(user)

    return render_template('auth/login.html', error=error)


# ── Login: Step 2 — MFA TOTP ─────────────────────────────────────────────────
@auth_bp.route('/mfa', methods=['GET', 'POST'])
@limiter.limit("10 per minute")
def mfa_verify():
    user_id = session.get('mfa_pending_user_id')
    if not user_id:
        return redirect(url_for('auth.login'))

    from app.models.user import User
    user = User.query.get(user_id)
    if not user:
        session.pop('mfa_pending_user_id', None)
        return redirect(url_for('auth.login'))

    error = None
    if request.method == 'POST':
        token = request.form.get('totp_token', '').strip().replace(' ', '')
        if user.verify_totp(token):
            remember = session.pop('mfa_pending_remember', False)
            session.pop('mfa_pending_user_id', None)
            complete_login(user, remember=remember, mfa_used=True)
            return _redirect_by_role(user)
        else:
            error = 'Invalid or expired code. Please try again.'

    return render_template('auth/mfa_verify.html', error=error, username=user.username)


# ── Logout ────────────────────────────────────────────────────────────────────
@auth_bp.route('/logout')
@login_required
def logout_view():
    logout(current_user)
    flash('You have been signed out.', 'info')
    return redirect(url_for('auth.login'))


# ── MFA Setup — enable MFA for own account ────────────────────────────────────
@auth_bp.route('/mfa/setup', methods=['GET', 'POST'])
@login_required
def mfa_setup():
    user = current_user

    if request.method == 'POST':
        action = request.form.get('action')

        if action == 'generate':
            # Generate new secret and show QR
            user.generate_mfa_secret()
            db.session.commit()
            return redirect(url_for('auth.mfa_setup'))

        elif action == 'confirm':
            token = request.form.get('totp_token', '').strip()
            if user.verify_totp(token):
                user.mfa_enabled = True
                db.session.commit()
                flash('MFA enabled successfully! Your account is now protected.', 'success')
                return redirect(url_for('user.profile'))
            else:
                flash('Invalid code — MFA not enabled. Try scanning again.', 'danger')

        elif action == 'disable':
            token = request.form.get('totp_token', '').strip()
            if user.verify_totp(token):
                user.mfa_enabled = False
                user.mfa_secret  = None
                db.session.commit()
                flash('MFA has been disabled.', 'warning')
                return redirect(url_for('user.profile'))
            else:
                flash('Invalid code — MFA not disabled.', 'danger')

    # Generate QR code image as base64
    qr_b64 = None
    if user.mfa_secret:
        img = qrcode.make(user.get_totp_uri())
        buf = io.BytesIO()
        img.save(buf, format='PNG')
        qr_b64 = base64.b64encode(buf.getvalue()).decode()

    return render_template('auth/mfa_setup.html', user=user, qr_b64=qr_b64)


# ── JWT token endpoint ────────────────────────────────────────────────────────
@auth_bp.route('/token', methods=['POST'])
@limiter.limit("5 per minute")
def get_token():
    data     = request.get_json(silent=True) or {}
    username = data.get('username', '').strip()
    password = data.get('password', '').strip()
    user, err = authenticate(username, password)
    if err:
        return {'error': err}, 401
    if user.mfa_enabled:
        return {'error': 'MFA required — use the web interface'}, 403
    complete_login(user, mfa_used=False)
    return {'access_token': generate_jwt(user), 'token_type': 'Bearer'}, 200


def _redirect_by_role(user):
    role = user.role.name
    if role == 'admin':   return redirect(url_for('admin.dashboard'))
    elif role == 'manager': return redirect(url_for('manager.dashboard'))
    return redirect(url_for('user.dashboard'))
