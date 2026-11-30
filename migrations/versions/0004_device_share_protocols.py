"""Device share protocol allow-list (revision 0004).

Revision ID: 0004
Revises: 0003
Create Date: 2026-11-29

Adds a nullable ``protocols`` JSON column to ``device_share`` so a share can
restrict the protocols a recipient may launch (e.g. ``["rdp", "vnc"]``).
A NULL value means "all protocols the device supports", preserving the
pre-existing behaviour. Adapted from the nightbot line's
``c3d5e7a91b24_device_protocols`` migration, retargeted at the mainline
``device_share`` table.

upgrade() is idempotent (it inspects the schema first) and the column type
is SQLite- and PostgreSQL-compatible.
"""
from alembic import op
import sqlalchemy as sa


revision = '0004'
down_revision = '0003'
branch_labels = None
depends_on = None

TABLE = 'device_share'
COLUMN = 'protocols'


def _table_names(bind):
    return set(sa.inspect(bind).get_table_names())


def _column_names(inspector, table):
    return {column['name'] for column in inspector.get_columns(table)}


def upgrade():
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if TABLE not in _table_names(bind):
        return
    if COLUMN in _column_names(inspector, TABLE):
        return
    op.add_column(TABLE, sa.Column(COLUMN, sa.JSON(), nullable=True))


def downgrade():
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if TABLE not in _table_names(bind):
        return
    if COLUMN not in _column_names(inspector, TABLE):
        return
    if bind.dialect.name == 'sqlite':
        with op.batch_alter_table(TABLE) as batch_op:
            batch_op.drop_column(COLUMN)
    else:
        op.drop_column(TABLE, COLUMN)
