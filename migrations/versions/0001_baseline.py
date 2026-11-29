"""Baseline schema for NEXUS (Alembic revision 0001).

Revision ID: 0001_baseline
Revises:
Create Date: 2026-11-28

Union of the two lines of work that met in this release: the P1 persisted
inventory (folders, tags, favorites, sharing, remote sessions) and the P0
hardening baseline (TOTP envelope columns, server-side session table, group
RBAC, validated egress addresses, audit metadata). The lifecycle columns added
by P0 Task 8 live in 0002_lifecycle.

It is also adoption-aware: a PostgreSQL volume created by the pre-Alembic
create_all() builds has the tables but is missing the columns added later.
upgrade() creates missing tables, adds missing columns, backfills NULL audit
timestamps, and only then enforces audit.timestamp NOT NULL. Running upgrade
twice is idempotent; run 'flask db stamp 0001_baseline' instead if a deployment
already matches the model exactly.
"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = '0001_baseline'
down_revision = None
branch_labels = None
depends_on = None

APP_TABLES = (
    'user', 'audit', 'recovery_code', 'device_folder', 'device',
    'remote_session', 'device_share', 'device_tag', 'device_favorite',
    'folder_share', 'group', 'group_member', 'group_device', 'sessions',
)


def _table_names(bind):
    return set(sa.inspect(bind).get_table_names())


def _column_names(inspector, table):
    return {column['name'] for column in inspector.get_columns(table)}


def _create_user():
    op.create_table(
        'user',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('email', sa.String(length=255), nullable=False),
        sa.Column('password_hash', sa.Text(), nullable=True),
        sa.Column('role', sa.String(length=30), nullable=False),
        sa.Column('totp_secret', sa.Text(), nullable=True),
        sa.Column('totp_envelope', sa.LargeBinary(), nullable=True),
        sa.Column('totp_dek_wrapped', sa.LargeBinary(), nullable=True),
        sa.Column('totp_enabled', sa.Boolean(), nullable=False),
        sa.Column('oidc_subject', sa.String(length=512), nullable=True),
        sa.Column('active', sa.Boolean(), nullable=False),
        sa.Column('session_version', sa.Integer(), nullable=False,
                  server_default=sa.text('0')),
        sa.Column('invite_token_hash', sa.String(length=128), nullable=True),
        sa.Column('invite_expires_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('email'),
        sa.UniqueConstraint('oidc_subject'),
    )


def _create_audit():
    op.create_table(
        'audit',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('user_id', sa.Integer(), nullable=True),
        sa.Column('event', sa.String(length=80), nullable=False),
        sa.Column('ip', sa.String(length=64), nullable=True),
        sa.Column('correlation_id', sa.String(length=64), nullable=True),
        sa.Column('detail', sa.String(length=255), nullable=True),
        sa.Column('meta_json', sa.Text(), nullable=True),
        sa.Column('timestamp', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id'),
    )


def _create_recovery_code():
    op.create_table(
        'recovery_code',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('user_id', sa.Integer(), nullable=False),
        sa.Column('code_hash', sa.Text(), nullable=False),
        sa.Column('used_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(['user_id'], ['user.id']),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_recovery_code_user_id', 'recovery_code', ['user_id'],
                    unique=False)


def _create_device_folder():
    op.create_table(
        'device_folder',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('name', sa.String(length=120), nullable=False),
        sa.Column('owner_id', sa.Integer(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(['owner_id'], ['user.id']),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_device_folder_owner_id', 'device_folder', ['owner_id'],
                    unique=False)


def _create_device():
    op.create_table(
        'device',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('name', sa.String(length=120), nullable=False),
        sa.Column('protocol', sa.String(length=30), nullable=False),
        sa.Column('host', sa.String(length=255), nullable=True),
        sa.Column('owner_id', sa.Integer(), nullable=False),
        sa.Column('folder_id', sa.Integer(), nullable=True),
        sa.Column('notes', sa.Text(), nullable=True),
        sa.Column('last_seen', sa.DateTime(timezone=True), nullable=True),
        sa.Column('guac_connection_id', sa.String(length=128), nullable=True),
        sa.Column('validated_addresses', sa.Text(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(['owner_id'], ['user.id']),
        sa.ForeignKeyConstraint(['folder_id'], ['device_folder.id']),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_device_owner_id', 'device', ['owner_id'], unique=False)
    op.create_index('ix_device_folder_id', 'device', ['folder_id'], unique=False)


def _create_remote_session():
    op.create_table(
        'remote_session',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('user_id', sa.Integer(), nullable=False),
        sa.Column('device_id', sa.Integer(), nullable=False),
        sa.Column('protocol', sa.String(length=20), nullable=False),
        sa.Column('status', sa.String(length=20), nullable=False),
        sa.Column('started_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('ended_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('guac_token_ref', sa.String(length=128), nullable=True),
        sa.ForeignKeyConstraint(['user_id'], ['user.id']),
        sa.ForeignKeyConstraint(['device_id'], ['device.id']),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_remote_session_user_id', 'remote_session', ['user_id'],
                    unique=False)
    op.create_index('ix_remote_session_device_id', 'remote_session', ['device_id'],
                    unique=False)
    op.create_index('ix_remote_session_status', 'remote_session', ['status'],
                    unique=False)


def _create_device_share():
    op.create_table(
        'device_share',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('device_id', sa.Integer(), nullable=False),
        sa.Column('user_id', sa.Integer(), nullable=False),
        sa.Column('permission', sa.String(length=20), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(['device_id'], ['device.id']),
        sa.ForeignKeyConstraint(['user_id'], ['user.id']),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('device_id', 'user_id', name='uq_device_share_device_user'),
    )
    op.create_index('ix_device_share_device_id', 'device_share', ['device_id'],
                    unique=False)
    op.create_index('ix_device_share_user_id', 'device_share', ['user_id'],
                    unique=False)


def _create_device_tag():
    op.create_table(
        'device_tag',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('device_id', sa.Integer(), nullable=False),
        sa.Column('tag', sa.String(length=64), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(['device_id'], ['device.id']),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('device_id', 'tag', name='uq_device_tag_device_tag'),
    )
    op.create_index('ix_device_tag_device_id', 'device_tag', ['device_id'],
                    unique=False)
    op.create_index('ix_device_tag_tag', 'device_tag', ['tag'], unique=False)


def _create_device_favorite():
    op.create_table(
        'device_favorite',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('user_id', sa.Integer(), nullable=False),
        sa.Column('device_id', sa.Integer(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(['device_id'], ['device.id']),
        sa.ForeignKeyConstraint(['user_id'], ['user.id']),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('user_id', 'device_id', name='uq_device_favorite_user_device'),
    )
    op.create_index('ix_device_favorite_user_id', 'device_favorite', ['user_id'],
                    unique=False)
    op.create_index('ix_device_favorite_device_id', 'device_favorite', ['device_id'],
                    unique=False)


def _create_folder_share():
    op.create_table(
        'folder_share',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('folder_id', sa.Integer(), nullable=False),
        sa.Column('user_id', sa.Integer(), nullable=False),
        sa.Column('permission', sa.String(length=20), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(['folder_id'], ['device_folder.id']),
        sa.ForeignKeyConstraint(['user_id'], ['user.id']),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('folder_id', 'user_id', name='uq_folder_share_folder_user'),
    )
    op.create_index('ix_folder_share_folder_id', 'folder_share', ['folder_id'],
                    unique=False)
    op.create_index('ix_folder_share_user_id', 'folder_share', ['user_id'],
                    unique=False)


def _create_group():
    op.create_table(
        'group',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('name', sa.String(length=80), nullable=False),
        sa.Column('owner_id', sa.Integer(), nullable=False),
        sa.ForeignKeyConstraint(['owner_id'], ['user.id']),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('owner_id', 'name', name='uq_group_owner_name'),
    )
    op.create_index('ix_group_owner_id', 'group', ['owner_id'], unique=False)


def _create_group_member():
    op.create_table(
        'group_member',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('group_id', sa.Integer(), nullable=False),
        sa.Column('user_id', sa.Integer(), nullable=False),
        sa.Column('role', sa.String(length=30), nullable=False),
        sa.ForeignKeyConstraint(['group_id'], ['group.id']),
        sa.ForeignKeyConstraint(['user_id'], ['user.id']),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('group_id', 'user_id', name='uq_group_member'),
    )
    op.create_index('ix_group_member_group_id', 'group_member', ['group_id'],
                    unique=False)
    op.create_index('ix_group_member_user_id', 'group_member', ['user_id'],
                    unique=False)


def _create_group_device():
    op.create_table(
        'group_device',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('group_id', sa.Integer(), nullable=False),
        sa.Column('device_id', sa.Integer(), nullable=False),
        sa.ForeignKeyConstraint(['group_id'], ['group.id']),
        sa.ForeignKeyConstraint(['device_id'], ['device.id']),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('group_id', 'device_id', name='uq_group_device'),
    )
    op.create_index('ix_group_device_group_id', 'group_device', ['group_id'],
                    unique=False)
    op.create_index('ix_group_device_device_id', 'group_device', ['device_id'],
                    unique=False)


def _create_sessions():
    op.create_table(
        'sessions',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('user_id', sa.Integer(), nullable=False),
        sa.Column('token_hash', sa.String(length=64), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['user_id'], ['user.id']),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_sessions_token_hash', 'sessions', ['token_hash'],
                    unique=True)
    op.create_index('ix_sessions_user_id', 'sessions', ['user_id'], unique=False)


_CREATE_TABLES = (
    ('user', _create_user),
    ('audit', _create_audit),
    ('recovery_code', _create_recovery_code),
    ('device_folder', _create_device_folder),
    ('device', _create_device),
    ('remote_session', _create_remote_session),
    ('device_share', _create_device_share),
    ('device_tag', _create_device_tag),
    ('device_favorite', _create_device_favorite),
    ('folder_share', _create_folder_share),
    ('group', _create_group),
    ('group_member', _create_group_member),
    ('group_device', _create_group_device),
    ('sessions', _create_sessions),
)


def _add_missing_columns(bind):
    """Adopt columns introduced after a database was created by create_all()."""
    inspector = sa.inspect(bind)

    if 'user' in _table_names(bind):
        user_columns = _column_names(inspector, 'user')
        if 'totp_envelope' not in user_columns:
            op.add_column('user', sa.Column('totp_envelope', sa.LargeBinary(),
                                            nullable=True))
        if 'totp_dek_wrapped' not in user_columns:
            op.add_column('user', sa.Column('totp_dek_wrapped', sa.LargeBinary(),
                                            nullable=True))
        if 'session_version' not in user_columns:
            op.add_column('user', sa.Column('session_version', sa.Integer(),
                                            nullable=False,
                                            server_default=sa.text('0')))
        if 'oidc_subject' not in user_columns:
            op.add_column('user', sa.Column('oidc_subject', sa.String(length=512),
                                            nullable=True))
            op.create_index('ix_user_oidc_subject', 'user', ['oidc_subject'],
                            unique=True)
        if 'invite_token_hash' not in user_columns:
            op.add_column('user', sa.Column('invite_token_hash',
                                            sa.String(length=128), nullable=True))
        if 'invite_expires_at' not in user_columns:
            op.add_column('user', sa.Column('invite_expires_at',
                                            sa.DateTime(timezone=True),
                                            nullable=True))
        if 'created_at' not in user_columns:
            op.add_column('user', sa.Column('created_at',
                                            sa.DateTime(timezone=True),
                                            nullable=True))

    if 'audit' in _table_names(bind):
        audit_columns = _column_names(inspector, 'audit')
        if 'ip' not in audit_columns:
            op.add_column('audit', sa.Column('ip', sa.String(length=64),
                                             nullable=True))
        if 'correlation_id' not in audit_columns:
            op.add_column('audit', sa.Column('correlation_id',
                                             sa.String(length=64), nullable=True))
        if 'detail' not in audit_columns:
            op.add_column('audit', sa.Column('detail', sa.String(length=255),
                                             nullable=True))
        if 'meta_json' not in audit_columns:
            op.add_column('audit', sa.Column('meta_json', sa.Text(),
                                             nullable=True))

    if 'device' in _table_names(bind):
        device_columns = _column_names(inspector, 'device')
        for name, column in (
                ('folder_id', sa.Column('folder_id', sa.Integer(), nullable=True)),
                ('notes', sa.Column('notes', sa.Text(), nullable=True)),
                ('last_seen', sa.Column('last_seen', sa.DateTime(timezone=True),
                                        nullable=True)),
                ('guac_connection_id', sa.Column('guac_connection_id',
                                                 sa.String(length=128),
                                                 nullable=True)),
                ('validated_addresses', sa.Column('validated_addresses',
                                                  sa.Text(), nullable=True)),
                ('created_at', sa.Column('created_at', sa.DateTime(timezone=True),
                                         nullable=True)),
                ('updated_at', sa.Column('updated_at', sa.DateTime(timezone=True),
                                         nullable=True)),
        ):
            if name not in device_columns:
                op.add_column('device', column)


def _enforce_audit_timestamp_not_null(bind):
    inspector = sa.inspect(bind)
    timestamp = next(column for column in inspector.get_columns('audit')
                     if column['name'] == 'timestamp')
    needs_not_null = bool(timestamp['nullable'])
    needs_timezone = (bind.dialect.name != 'sqlite'
                      and not getattr(timestamp['type'], 'timezone', False))
    if not needs_not_null and not needs_timezone:
        return
    if needs_not_null:
        null_rows = bind.execute(
            sa.text('SELECT COUNT(*) FROM audit WHERE timestamp IS NULL')
        ).scalar_one()
        if null_rows:
            print('[0001_baseline] destructive: rewriting %d NULL '
                  'audit.timestamp row(s) with CURRENT_TIMESTAMP' % null_rows)
        op.execute(
            sa.text('UPDATE audit SET timestamp = CURRENT_TIMESTAMP '
                    'WHERE timestamp IS NULL'))
    target_type = sa.DateTime(timezone=True) if needs_timezone else None
    if bind.dialect.name == 'sqlite':
        with op.batch_alter_table('audit') as batch_op:
            batch_op.alter_column('timestamp',
                                  existing_type=timestamp['type'],
                                  type_=target_type,
                                  nullable=False)
    else:
        op.alter_column('audit', 'timestamp',
                        existing_type=timestamp['type'],
                        type_=target_type,
                        nullable=False)


def upgrade():
    bind = op.get_bind()
    existing = _table_names(bind)

    for table, create in _CREATE_TABLES:
        if table not in existing:
            create()

    _add_missing_columns(bind)
    _enforce_audit_timestamp_not_null(bind)


def downgrade():
    # Destructive by design: the baseline owns every application table. In
    # production roll back with the database backup, not with downgrade.
    bind = op.get_bind()
    existing = _table_names(bind)
    for table in reversed(APP_TABLES):
        if table in existing:
            op.drop_table(table)
