from flask import render_template, request
from flask_login import current_user
from app.services.log_service import log_action


def register_errors(app):

    @app.errorhandler(403)
    def forbidden(e):
        if current_user.is_authenticated:
            log_action(
                user_id=current_user.id,
                username=current_user.username,
                action='access_attempt',
                resource=request.path,
                status='DENIED',
                details='403 Forbidden',
                ip=request.remote_addr,
            )
        return render_template('errors/403.html'), 403

    @app.errorhandler(404)
    def not_found(e):
        return render_template('errors/404.html'), 404

    @app.errorhandler(429)
    def rate_limited(e):
        return render_template('errors/429.html'), 429

    @app.errorhandler(500)
    def server_error(e):
        return render_template('errors/500.html'), 500
