"""key of the leaked password references and passwords waiting for the breach check

The plain hashes stored by older versions are replaced when the API starts, because
the encryption key is not available to a migration (see ``app.password_ref``).

Revision ID: 20261231_01_password
Revises: 20261230_01_outbound
"""
from alembic import op
import sqlalchemy as sa

revision = "20261231_01_password"
down_revision = "20261230_01_outbound"
branch_labels = None
depends_on = None

_TS = sa.DateTime(timezone=True)


def upgrade() -> None:
    bind = op.get_bind()
    if not sa.inspect(bind).has_table("password_key"):
        op.create_table(
            "password_key",
            sa.Column("id", sa.Integer(), primary_key=True, autoincrement=False),
            sa.Column("key_id", sa.String(16), nullable=False),
            sa.Column("sealed", sa.LargeBinary(), nullable=False),
            sa.Column("created_at", _TS, nullable=False),
        )
    if not sa.inspect(bind).has_table("password_check"):
        op.create_table(
            "password_check",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("connection_id", sa.Integer(),
                      sa.ForeignKey("integration_connections.id", ondelete="CASCADE"), nullable=False),
            sa.Column("finding_id", sa.Integer(), sa.ForeignKey("exposure_finding.id", ondelete="CASCADE"),
                      nullable=False),
            sa.Column("key_id", sa.String(16), nullable=False),
            sa.Column("sealed", sa.LargeBinary(), nullable=False),
            sa.Column("created_at", _TS, nullable=False),
            sa.UniqueConstraint("finding_id", name="uq_password_check_finding"),
        )
    existing = {i["name"] for i in sa.inspect(bind).get_indexes("password_check")}
    if "ix_password_check_connection" not in existing:
        op.create_index("ix_password_check_connection", "password_check", ["connection_id"])


def downgrade() -> None:
    """The references cannot be turned back into hashes: restore the backup instead."""
    op.drop_table("password_check")
    op.drop_table("password_key")
