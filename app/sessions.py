"""Server-side session store.

A Flask cookie is a signed bearer token, so it stays valid until it expires no
matter what the server does: `session.clear()` only clears the client copy.
This module keeps the authoritative record in the `sessions` table and stores
only a SHA-256 hash of the opaque token, so a database read cannot mint
sessions.

Flask cookie contract (Task 3):
  * new logins carry `sid` -> the opaque token; require_auth() looks it up on
    every request and rejects missing/revoked/expired records;
  * cookies issued before this deploy (uid/mfa_verified only, or the Task-2
    `sv` epoch) remain valid for at most PERMANENT_SESSION_LIFETIME (1 hour)
    and are then gone; they can be revoked immediately by bumping
    User.session_version (logout-all does this);
  * logout and the revoke endpoints delete the row, so a replayed cookie fails
    even inside that window.

No routes or Flask request handling live here; app/main.py consumes these
functions. Database imports stay lazy to avoid a circular import at startup.
"""
import hashlib
import secrets
from datetime import datetime, timezone

from flask import current_app

TOKEN_BYTES = 32


def hash_token(token):
    """Return the at-rest representation of an opaque session token.

    Tokens are 256-bit random values, so an unsalted SHA-256 is enough to make
    the stored column useless for authentication while keeping lookup a single
    indexed equality match.
    """
    return hashlib.sha256(token.encode()).hexdigest()


def define_server_session(db):
    """Create and return the `ServerSession` model bound to the app's db.

    Called from app/main.py so the table is registered with the same metadata
    as the other models; migrations/0001_baseline.py owns its DDL.
    """
    class ServerSession(db.Model):
        __tablename__ = 'sessions'
        id = db.Column(db.Integer, primary_key=True)
        user_id = db.Column(db.Integer, db.ForeignKey('user.id'),
                            nullable=False, index=True)
        token_hash = db.Column(db.String(64), nullable=False, unique=True,
                               index=True)
        created_at = db.Column(db.DateTime(timezone=True), nullable=False,
                               default=lambda: datetime.now(timezone.utc))

    return ServerSession


def prune_expired_sessions(user_id):
    """Delete this user's expired rows; returns the number removed.

    Called on login (inside the caller's transaction) so a returning user's
    table stays bounded even when their old cookies are never replayed. A
    globally dormant account still keeps its rows until its next login; a
    periodic sweep belongs to the Alembic-era maintenance work (Task 7/8).
    """
    from .main import ServerSession, db

    cutoff = datetime.now(timezone.utc) - current_app.permanent_session_lifetime
    return (db.session.query(ServerSession)
            .filter(ServerSession.user_id == user_id,
                    ServerSession.created_at < cutoff)
            .delete(synchronize_session=False))


def create_server_session(user_id):
    """Persist a new session for user_id and return the opaque token.

    The token is only ever returned to the caller; the database keeps its hash.
    """
    from .main import ServerSession, db

    token = secrets.token_urlsafe(TOKEN_BYTES)
    prune_expired_sessions(user_id)
    db.session.add(ServerSession(user_id=user_id, token_hash=hash_token(token)))
    db.session.commit()
    return token


def _is_expired(created_at):
    """Whether a record outlived the Flask session cookie lifetime."""
    if created_at is None:
        return False
    lifetime = current_app.permanent_session_lifetime
    if created_at.tzinfo is None:
        # SQLite drops tzinfo even for DateTime(timezone=True).
        created_at = created_at.replace(tzinfo=timezone.utc)
    return datetime.now(timezone.utc) - created_at > lifetime


def lookup_session(token):
    """Return the live ServerSession for token, or None.

    Missing, revoked and expired records all return None. An expired record is
    deleted so stale rows do not accumulate when a cookie was never replayed.
    """
    if not token:
        return None
    from .main import ServerSession, db

    record = (db.session.query(ServerSession)
              .filter_by(token_hash=hash_token(token)).first())
    if record is None:
        return None
    if _is_expired(record.created_at):
        db.session.delete(record)
        db.session.commit()
        return None
    return record


def revoke_session(token):
    """Delete one session row by token; returns the number deleted."""
    if not token:
        return 0
    from .main import ServerSession, db

    deleted = (db.session.query(ServerSession)
               .filter_by(token_hash=hash_token(token))
               .delete(synchronize_session=False))
    db.session.commit()
    return deleted


def delete_user_sessions(user_id):
    """Delete every session row for user_id; returns the number removed.

    Does not commit: callers that must also bump User.session_version run both
    in one transaction so a failure cannot leave live sessions behind.
    """
    from .main import ServerSession, db

    return (db.session.query(ServerSession)
            .filter_by(user_id=user_id)
            .delete(synchronize_session=False))


def revoke_user_sessions(user_id):
    """Delete every session row for user_id; returns the number revoked."""
    from .main import db

    deleted = delete_user_sessions(user_id)
    db.session.commit()
    return deleted
