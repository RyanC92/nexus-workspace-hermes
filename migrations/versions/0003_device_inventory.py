"""Persisted device inventory: tags, favorites, notes, last_seen, folder shares.

Revision ID: 0003_device_inventory
Revises: 0002_authz_lifecycle
Create Date: 2026-11-26

Protocol stays a String(20) at the database layer; the API enforces the
ssh/rdp/vnc/rustdesk enum so existing rows are never rewritten destructively.
Existing mixed-case protocol values are lowercased in place.
"""

from alembic import op
import sqlalchemy as sa

revision = "0003_device_inventory"
down_revision = "0002_authz_lifecycle"
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table("device") as batch:
        batch.add_column(sa.Column("notes", sa.Text(), nullable=True))
        batch.add_column(sa.Column("last_seen", sa.DateTime(timezone=True), nullable=True))

    op.execute("UPDATE device SET protocol = lower(protocol)")

    op.create_table(
        "device_tag",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("device_id", sa.Integer(), nullable=False),
        sa.Column("tag", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["device_id"], ["device.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("device_id", "tag", name="uq_device_tag_device_tag"),
    )
    op.create_index("ix_device_tag_device_id", "device_tag", ["device_id"])
    op.create_index("ix_device_tag_tag", "device_tag", ["tag"])

    op.create_table(
        "device_favorite",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("device_id", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["device_id"], ["device.id"]),
        sa.ForeignKeyConstraint(["user_id"], ["user.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("user_id", "device_id", name="uq_device_favorite_user_device"),
    )
    op.create_index("ix_device_favorite_user_id", "device_favorite", ["user_id"])
    op.create_index("ix_device_favorite_device_id", "device_favorite", ["device_id"])

    op.create_table(
        "folder_share",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("folder_id", sa.Integer(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("permission", sa.String(length=20), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["folder_id"], ["device_folder.id"]),
        sa.ForeignKeyConstraint(["user_id"], ["user.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("folder_id", "user_id", name="uq_folder_share_folder_user"),
    )
    op.create_index("ix_folder_share_folder_id", "folder_share", ["folder_id"])
    op.create_index("ix_folder_share_user_id", "folder_share", ["user_id"])


def downgrade():
    op.drop_index("ix_folder_share_user_id", table_name="folder_share")
    op.drop_index("ix_folder_share_folder_id", table_name="folder_share")
    op.drop_table("folder_share")

    op.drop_index("ix_device_favorite_device_id", table_name="device_favorite")
    op.drop_index("ix_device_favorite_user_id", table_name="device_favorite")
    op.drop_table("device_favorite")

    op.drop_index("ix_device_tag_tag", table_name="device_tag")
    op.drop_index("ix_device_tag_device_id", table_name="device_tag")
    op.drop_table("device_tag")

    with op.batch_alter_table("device") as batch:
        batch.drop_column("last_seen")
        batch.drop_column("notes")
