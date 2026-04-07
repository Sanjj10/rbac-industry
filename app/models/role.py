from app import db
from datetime import datetime


class Permission(db.Model):
    __tablename__ = 'permissions'

    id          = db.Column(db.Integer, primary_key=True)
    name        = db.Column(db.String(64), unique=True, nullable=False)
    description = db.Column(db.String(256), default='')
    created_at  = db.Column(db.DateTime, default=datetime.utcnow)

    def __repr__(self):
        return f'<Permission {self.name}>'


class RolePermission(db.Model):
    __tablename__ = 'role_permissions'

    id            = db.Column(db.Integer, primary_key=True)
    role_id       = db.Column(db.Integer, db.ForeignKey('roles.id', ondelete='CASCADE'), nullable=False)
    permission_id = db.Column(db.Integer, db.ForeignKey('permissions.id', ondelete='CASCADE'), nullable=False)

    __table_args__ = (db.UniqueConstraint('role_id', 'permission_id'),)


class Role(db.Model):
    __tablename__ = 'roles'

    id          = db.Column(db.Integer, primary_key=True)
    name        = db.Column(db.String(32), unique=True, nullable=False)
    description = db.Column(db.String(256), default='')
    created_at  = db.Column(db.DateTime, default=datetime.utcnow)

    # Relationships
    users       = db.relationship('User', backref='role', lazy='dynamic')
    role_perms  = db.relationship('RolePermission', cascade='all, delete-orphan', lazy='dynamic')

    def get_permissions(self):
        """Return list of permission name strings for this role."""
        rp_ids = [rp.permission_id for rp in self.role_perms.all()]
        return [p.name for p in Permission.query.filter(Permission.id.in_(rp_ids)).all()]

    def has_permission(self, perm_name: str) -> bool:
        return perm_name in self.get_permissions()

    def add_permission(self, perm_name: str):
        perm = Permission.query.filter_by(name=perm_name).first()
        if perm and not RolePermission.query.filter_by(role_id=self.id, permission_id=perm.id).first():
            db.session.add(RolePermission(role_id=self.id, permission_id=perm.id))

    def remove_permission(self, perm_name: str):
        perm = Permission.query.filter_by(name=perm_name).first()
        if perm:
            RolePermission.query.filter_by(role_id=self.id, permission_id=perm.id).delete()

    def __repr__(self):
        return f'<Role {self.name}>'
