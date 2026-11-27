"""Account lifecycle, OIDC issuer and the P1 inventory deltas (revision 0002).

Revision ID: 0002_lifecycle
Revises: 0001_baseline
Create Date: 2026-11-28

P0 Task 8 adds:

  * user.oidc_issuer - OIDC identity is (issuer, subject), never email;
  * user.email_verified_at - admin-attested timestamp set when an
    admin-delivered lifecycle token is redeemed;
  * user.lifecycle_token_hash/expires - invite and password-reset tokens,
    stored only as a SHA-256 digest and consumed single-use.

The P1 inventory deltas (folders, tags, favorites, sharing, remote sessions,
notes/last_seen/guac_connection_id) are already part of the reconciled
0001_baseline for fresh databases. This revision re-applies them defensively
for databases that were stamped at 0001 before the inventory landed, so the
chain preserves both lines of work.

All columns are nullable so adoption of an existing 0001 database needs no
backfill. upgrade() is idempotent: it inspects the schema first.
"""
from alembic import op
import sqlalchemy as sa


revision = '0002_lifecycle'
down_revision = '0001_baseline'
branch_labels = None
depends_on = None

_COLUMNS = (
    ('oidc_issuer', sa.String(length=512)),
    ('email_verified_at', sa.DateTime(timezone=True)),
    ('lifecycle_token_hash', sa.String(length=64)),
    ('lifecycle_token_expires', sa.DateTime(timezone=True)),
)
_INDEX = 'ix_user_lifecycle_token_hash'


def _table_names(bind):
    return set(sa.inspect(bind).get_table_names())


def _column_names(inspector, table):
    return {column['name'] for column in inspector.get_columns(table)}


def _add_column_if_missing(table, name, column):
    inspector = sa.inspect(op.get_bind())
    if table not in _table_names(op.get_bind()):
        return
    if name not in _column_names(inspector, table):
        op.add_column(table, column)


def upgrade():
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    existing = _column_names(inspector, 'user')
    for name, column_type in _COLUMNS:
        if name not in existing:
            op.add_column('user', sa.Column(name, column_type, nullable=True))
    indexes = {index['name'] for index in inspector.get_indexes('user')}
    if _INDEX not in indexes:
        op.create_index(_INDEX, 'user', ['lifecycle_token_hash'], unique=False)

    # P1 inventory deltas, defensively re-applied (no-ops on a fresh 0001).
    for name, column in (
            ('invite_token_hash', sa.Column('invite_token_hash',
                                            sa.String(length=128), nullable=True)),
            ('invite_expires_at', sa.Column('invite_expires_at',
                                            sa.DateTime(timezone=True),
                                            nullable=True)),
            ('created_at', sa.Column('created_at', sa.DateTime(timezone=True),
                                     nullable=True)),
    ):
        _add_column_if_missing('user', name, column)

    for name, column in (
            ('ip', sa.Column('ip', sa.String(length=64), nullable=True)),
            ('detail', sa.Column('detail', sa.String(length=255), nullable=True)),
            ('correlation_id', sa.Column('correlation_id', sa.String(length=64),
                                         nullable=True)),
            ('meta_json', sa.Column('meta_json', sa.Text(), nullable=True)),
    ):
        _add_column_if_missing('audit', name, column)

    for name, column in (
            ('folder_id', sa.Column('folder_id', sa.Integer(), nullable=True)),
            ('notes', sa.Column('notes', sa.Text(), nullable=True)),
            ('last_seen', sa.Column('last_seen', sa.DateTime(timezone=True),
                                    nullable=True)),
            ('guac_connection_id', sa.Column('guac_connection_id',
                                             sa.String(length=128),
                                             nullable=True)),
            ('validated_addresses', sa.Column('validated_addresses', sa.Text(),
                                              nullable=True)),
            ('created_at', sa.Column('created_at', sa.DateTime(timezone=True),
                                     nullable=True)),
            ('updated_at', sa.Column('updated_at', sa.DateTime(timezone=True),
                                     nullable=True)),
    ):
        _add_column_if_missing('device', name, column)


def downgrade():
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    indexes = {index['name'] for index in inspector.get_indexes('user')}
    if _INDEX in indexes:
        op.drop_index(_INDEX, table_name='user')
    existing = _column_names(inspector, 'user')
    for name, _column_type in reversed(_COLUMNS):
        if name not in existing:
            continue
        if bind.dialect.name == 'sqlite':
            with op.batch_alter_table('user') as batch_op:
                batch_op.drop_column(name)
        else:
            op.drop_column('user', name)
