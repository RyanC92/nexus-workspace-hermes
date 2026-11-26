"""Server RBAC, TOTP envelope encryption, recovery codes and lifecycle.

Revision ID: 0002_authz_lifecycle
Revises: 0001_baseline
Create Date: 2026-11-26

Plaintext TOTP seeds from the baseline are cleared: they cannot be encrypted
inside a portable migration without the externally managed key, so affected
users must re-enroll on their next login.  This is intentionally safe rather
than silently keeping plaintext material.
"""

from alembic import op
import sqlalchemy as sa

revision = "0002_authz_lifecycle"
down_revision = "0001_baseline"
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table("user") as batch:
        batch.alter_column("totp_secret", existing_type=sa.String(length=64), type_=sa.Text(), existing_nullable=True)
        batch.add_column(sa.Column("session_version", sa.Integer(), nullable=False, server_default="0"))
        batch.add_column(sa.Column("oidc_issuer", sa.String(length=512), nullable=True))
        batch.add_column(sa.Column("invite_token_hash", sa.String(length=128), nullable=True))
        batch.add_column(sa.Column("invite_expires_at", sa.DateTime(timezone=True), nullable=True))
        batch.add_column(sa.Column("created_at", sa.DateTime(timezone=True), nullable=True))

    # Use the SQL boolean literal; PostgreSQL rejects an integer assignment to
    # a boolean column (SQLite accepts both, so tests alone missed this).
    op.execute('UPDATE "user" SET totp_secret = NULL, totp_enabled = FALSE WHERE totp_secret IS NOT NULL')

    op.create_table(
        "recovery_code",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("code_hash", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["user_id"], ["user.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_recovery_code_user_id", "recovery_code", ["user_id"])

    with op.batch_alter_table("audit") as batch:
        batch.add_column(sa.Column("ip", sa.String(length=64), nullable=True))
        batch.add_column(sa.Column("correlation_id", sa.String(length=64), nullable=True))
        batch.add_column(sa.Column("detail", sa.String(length=255), nullable=True))

    op.create_table(
        "device_folder",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("owner_id", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["owner_id"], ["user.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_device_folder_owner_id", "device_folder", ["owner_id"])

    op.create_table(
        "device",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("protocol", sa.String(length=20), nullable=False),
        sa.Column("host", sa.String(length=255), nullable=True),
        sa.Column("owner_id", sa.Integer(), nullable=False),
        sa.Column("folder_id", sa.Integer(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["owner_id"], ["user.id"]),
        sa.ForeignKeyConstraint(["folder_id"], ["device_folder.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_device_owner_id", "device", ["owner_id"])
    op.create_index("ix_device_folder_id", "device", ["folder_id"])

    op.create_table(
        "device_share",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("device_id", sa.Integer(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("permission", sa.String(length=20), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["device_id"], ["device.id"]),
        sa.ForeignKeyConstraint(["user_id"], ["user.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("device_id", "user_id", name="uq_device_share_device_user"),
    )
    op.create_index("ix_device_share_device_id", "device_share", ["device_id"])
    op.create_index("ix_device_share_user_id", "device_share", ["user_id"])


def downgrade():
    op.drop_index("ix_device_share_user_id", table_name="device_share")
    op.drop_index("ix_device_share_device_id", table_name="device_share")
    op.drop_table("device_share")
    op.drop_index("ix_device_folder_id", table_name="device")
    op.drop_index("ix_device_owner_id", table_name="device")
    op.drop_table("device")
    op.drop_index("ix_device_folder_owner_id", table_name="device_folder")
    op.drop_table("device_folder")

    with op.batch_alter_table("audit") as batch:
        batch.drop_column("detail")
        batch.drop_column("correlation_id")
        batch.drop_column("ip")

    op.drop_index("ix_recovery_code_user_id", table_name="recovery_code")
    op.drop_table("recovery_code")

    with op.batch_alter_table("user") as batch:
        batch.drop_column("created_at")
        batch.drop_column("invite_expires_at")
        batch.drop_column("invite_token_hash")
        batch.drop_column("oidc_issuer")
        batch.drop_column("session_version")
        batch.alter_column("totp_secret", existing_type=sa.Text(), type_=sa.String(length=64), existing_nullable=True)
