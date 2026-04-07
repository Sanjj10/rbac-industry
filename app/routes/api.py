from flask import Blueprint, jsonify, request
from flask_jwt_extended import jwt_required, get_jwt_identity, get_jwt

from app.models.user import User, AccessLog
from app.models.role import Role
from app.services.log_service import get_stats

api_bp = Blueprint('api', __name__)


def _check_perm(claims, perm):
    return perm in claims.get('permissions', [])


@api_bp.route('/health')
def health():
    return jsonify({'status': 'ok', 'version': '2.0.0'})


@api_bp.route('/me')
@jwt_required()
def me():
    username = get_jwt_identity()
    user     = User.query.filter_by(username=username).first_or_404()
    return jsonify({
        'id':          user.id,
        'username':    user.username,
        'full_name':   user.full_name,
        'email':       user.email,
        'role':        user.role.name,
        'permissions': user.get_permissions(),
        'is_active':   user.is_active,
        'last_login':  user.last_login.isoformat() if user.last_login else None,
    })


@api_bp.route('/users')
@jwt_required()
def list_users():
    claims = get_jwt()
    if not _check_perm(claims, 'view_users'):
        return jsonify({'error': 'Permission denied'}), 403
    users = User.query.join(Role).all()
    return jsonify([{
        'id':        u.id,
        'username':  u.username,
        'full_name': u.full_name,
        'role':      u.role.name,
        'is_active': u.is_active,
    } for u in users])


@api_bp.route('/stats')
@jwt_required()
def stats():
    claims = get_jwt()
    if not _check_perm(claims, 'view_analytics'):
        return jsonify({'error': 'Permission denied'}), 403
    data = get_stats()
    data['total_users']  = User.query.count()
    data['active_users'] = User.query.filter_by(is_active=True).count()
    return jsonify(data)


@api_bp.route('/logs')
@jwt_required()
def logs():
    claims = get_jwt()
    if not _check_perm(claims, 'view_logs'):
        return jsonify({'error': 'Permission denied'}), 403
    limit = min(int(request.args.get('limit', 50)), 500)
    logs  = AccessLog.query.order_by(AccessLog.id.desc()).limit(limit).all()
    return jsonify([lg.to_dict() for lg in logs])
