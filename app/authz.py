"""Role-based access control for group-scoped device operations.

The group owner is implicit (Group.owner_id) and can never be assigned through
the membership API. GroupMember.role stores one of admin/operator/auditor.

Permission matrix (group-scoped):
    owner    -> manage members; share/revoke devices owned by group members
    admin    -> manage members; share/revoke devices owned by group members
    operator -> share/revoke only devices it owns
    auditor  -> read-only
    none     -> 404, never 403: non-members must not learn a group exists

User.role is global. A global auditor is read-only on mutating endpoints
(AUDITOR_READ_ONLY), except that it may remove its own group membership
(self-leave is an exit, not a content mutation); group roles govern
membership-scoped actions.
"""

AUDITOR_READ_ONLY = True
GROUP_ROLES = ('admin', 'operator', 'auditor')

# Global administration (account lifecycle, recovery) is narrower than the
# group roles: only a global admin may invite or disable accounts. This
# matches the existing admin-only TOTP recovery gate and is deliberately not
# widened to 'owner' (not a global role today).
ADMIN_ROLES = frozenset({'admin'})

# Global roles that may read the server audit trail (GET /api/audit, Task 6).
# This is the single source for that decision; app/main.py imports it instead
# of duplicating the set. 'owner' is not a global User.role today (the CLI
# only creates admin/operator/auditor), but it is accepted so a deployment
# that provisions one directly is not silently locked out. Operators are
# write-capable and deliberately excluded.
AUDIT_READER_ROLES = frozenset({'auditor', 'admin', 'owner'})

# Actions checked by require_group_perm(); roles allowed to perform each.
GROUP_PERMISSIONS = {
    'read': frozenset({'owner', 'admin', 'operator', 'auditor'}),
    'manage_members': frozenset({'owner', 'admin'}),
    'share_device': frozenset({'owner', 'admin', 'operator'}),
    'share_any_device': frozenset({'owner', 'admin'}),
    'revoke_any_device': frozenset({'owner', 'admin'}),
}


def actor_group_role(group, uid):
    """Return the actor's role in `group`: owner|admin|operator|auditor|none.

    `group` may be None or a Group instance; the owner is derived from
    Group.owner_id rather than trusting a membership row.
    """
    from .main import GroupMember, db

    if group is None or uid is None:
        return 'none'
    if group.owner_id == uid:
        return 'owner'
    row = (db.session.query(GroupMember.role)
           .filter_by(group_id=group.id, user_id=uid).first())
    if not row:
        return 'none'
    role = row[0]
    # 'owner' is reserved for Group.owner_id; never honour it from a row.
    return role if role in GROUP_ROLES else 'none'


def role_allows(role, action):
    """Whether `role` grants `action` in GROUP_PERMISSIONS."""
    if action not in GROUP_PERMISSIONS:
        raise ValueError('unknown group permission: %r' % (action,))
    return role in GROUP_PERMISSIONS[action]


def require_group_perm(group_id, uid, action):
    """Return the group if uid may perform action, else abort 404/403.

    404 (not 403) for missing groups and non-members so group existence is not
    leaked; 403 when the actor is a member whose role is insufficient.
    """
    from flask import abort

    from .main import Group, db

    if action not in GROUP_PERMISSIONS:
        raise ValueError('unknown group permission: %r' % (action,))
    group = db.session.get(Group, group_id)
    if group is None:
        abort(404)
    role = actor_group_role(group, uid)
    if role == 'none':
        abort(404)
    if not role_allows(role, action):
        abort(403)
    return group


def is_read_only_actor(user):
    """Global auditors may read but never mutate devices or groups."""
    return bool(AUDITOR_READ_ONLY and user is not None
                and getattr(user, 'role', None) == 'auditor')


def is_admin(user):
    """Whether user may perform global account-lifecycle administration.

    Inactive actors are refused even when their role is admin: a disabled
    account must not keep administering other accounts through a stale cookie.
    """
    return bool(user is not None and getattr(user, 'active', True)
                and getattr(user, 'role', None) in ADMIN_ROLES)
