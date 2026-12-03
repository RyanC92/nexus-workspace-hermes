"""Device RDP credentials and settings (revision 0005).

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-03

Adds nullable columns to ``device`` for storing IronRDP credentials (username,
encrypted password, domain) and a JSON blob of RDP-specific options (desktop
size, color depth, audio redirection). All columns are nullable so existing
rows and non-RDP devices are unaffected.
"""
from alembic import op
import sqlalchemy as sa


revision = '0005'
down_revision = '0004'
branch_labels = None
depends_on = None

TABLE = 'device'
COLUMNS = [
    ('rdp_username', sa.String(120), True),
    ('rdp_password_enc', sa.Text(), True),
    ('rdp_domain', sa.String(120), True),
    ('rdp_settings', sa.Text(), True),
]


def _table_names(bind):
    return set(sa.inspect(bind).get_table_names())


def _column_names(inspector, table):
    return {column['name'] for column in inspector.get_columns(table)}


def upgrade():
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if TABLE not in _table_names(bind):
        return
    existing = _column_names(inspector, TABLE)
    for name, typ, nullable in COLUMNS:
        if name in existing:
            continue
        op.add_column(TABLE, sa.Column(name, typ, nullable=nullable))


def downgrade():
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if TABLE not in _table_names(bind):
        return
    existing = _column_names(inspector, TABLE)
    for name, typ, nullable in COLUMNS:
        if name not in existing:
            continue
        if bind.dialect.name == 'sqlite':
            with op.batch_alter_table(TABLE) as batch_op:
                batch_op.drop_column(name)
        else:
            op.drop_column(TABLE, name)
