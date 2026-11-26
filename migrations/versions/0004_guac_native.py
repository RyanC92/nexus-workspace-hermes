"""Native Guacamole RDP: server-managed connection ids and authorized sessions.

Revision ID: 0004_guac_native
Revises: 0003_device_inventory
Create Date: 2026-11-26

The browser's legacy localStorage endpoint -> connection mapping is no longer
trusted. Device.guac_connection_id is the server-managed source of truth and
remote_session records each authorization without storing gateway secrets.
"""

from alembic import op
import sqlalchemy as sa

revision = "0004_guac_native"
down_revision = "0003_device_inventory"
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table("device") as batch:
        batch.add_column(sa.Column("guac_connection_id", sa.String(length=128), nullable=True))

    op.create_table(
        "remote_session",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("device_id", sa.Integer(), nullable=False),
        sa.Column("protocol", sa.String(length=20), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("ended_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("guac_token_ref", sa.String(length=128), nullable=True),
        sa.ForeignKeyConstraint(["user_id"], ["user.id"]),
        sa.ForeignKeyConstraint(["device_id"], ["device.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_remote_session_user_id", "remote_session", ["user_id"])
    op.create_index("ix_remote_session_device_id", "remote_session", ["device_id"])
    op.create_index("ix_remote_session_status", "remote_session", ["status"])


def downgrade():
    op.drop_index("ix_remote_session_status", table_name="remote_session")
    op.drop_index("ix_remote_session_device_id", table_name="remote_session")
    op.drop_index("ix_remote_session_user_id", table_name="remote_session")
    op.drop_table("remote_session")

    with op.batch_alter_table("device") as batch:
        batch.drop_column("guac_connection_id")
