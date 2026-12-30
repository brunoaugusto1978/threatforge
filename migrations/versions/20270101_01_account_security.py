"""two-factor sign-in, password recovery and attempts limit

Revision ID: 20270101_01_account
Revises: 20261231_01_password
"""
from alembic import op
import sqlalchemy as sa

revision = "20270101_01_account"
down_revision = "20261231_01_password"
branch_labels = None
depends_on = None

_TS = sa.DateTime(timezone=True)


def upgrade() -> None:
    tables = set(sa.inspect(op.get_bind()).get_table_names())
    if "user_mfa" not in tables:
        op.create_table(
            "user_mfa",
            sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="CASCADE"),
                      primary_key=True, autoincrement=False),
            sa.Column("key_id", sa.String(16), nullable=False),
            sa.Column("sealed", sa.LargeBinary(), nullable=False),
            sa.Column("recovery", sa.JSON(), nullable=False),
            sa.Column("last_step", sa.BigInteger(), nullable=False),
            sa.Column("enabled_at", _TS, nullable=True),
            sa.Column("created_at", _TS, nullable=False),
        )
    if "password_reset" not in tables:
        op.create_table(
            "password_reset",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
            sa.Column("token_hash", sa.String(64), nullable=False),
            sa.Column("expires_at", _TS, nullable=False),
            sa.Column("created_at", _TS, nullable=False),
        )
        op.create_index("ix_password_reset_token_hash", "password_reset", ["token_hash"], unique=True)
        op.create_index("ix_password_reset_user_id", "password_reset", ["user_id"])
    if "auth_attempt" not in tables:
        op.create_table(
            "auth_attempt",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("key", sa.String(64), nullable=False),
            sa.Column("created_at", _TS, nullable=False),
        )
        op.create_index("ix_auth_attempt_key", "auth_attempt", ["key", "created_at"])
        op.create_index("ix_auth_attempt_created_at", "auth_attempt", ["created_at"])


def downgrade() -> None:
    op.drop_table("auth_attempt")
    op.drop_table("password_reset")
    op.drop_table("user_mfa")
