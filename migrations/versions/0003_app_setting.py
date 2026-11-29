"""Application settings, one row per key (revision 0003).

Revision ID: 0003
Revises: 0002_lifecycle
Create Date: 2026-11-29

Adds the admin-configurable app_setting table. The first consumer is the
global native-remote concurrent-session cap (key 'remote_max_sessions_per_user',
default 2), but the table is generic: any future scalar setting is one row.

No rows are seeded: a missing row means "use the built-in default", so a
deployment that never touches the admin setting behaves exactly as before.
upgrade() is idempotent (it inspects the schema first) and the column types are
SQLite- and PostgreSQL-compatible.
"""
from alembic import op
import sqlalchemy as sa


revision = '0003'
down_revision = '0002_lifecycle'
branch_labels = None
depends_on = None

TABLE = 'app_setting'


def _table_names(bind):
    return set(sa.inspect(bind).get_table_names())


def upgrade():
    if TABLE in _table_names(op.get_bind()):
        return
    op.create_table(
        TABLE,
        sa.Column('key', sa.Text(), nullable=False),
        sa.Column('value', sa.Text(), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('updated_by', sa.Integer(), nullable=True),
        sa.PrimaryKeyConstraint('key'),
    )


def downgrade():
    if TABLE in _table_names(op.get_bind()):
        op.drop_table(TABLE)
