"""deletion of a customer with a waiting time

Revision ID: 20270104_01_deletion
Revises: 20270103_01_suffix
"""
from alembic import op
import sqlalchemy as sa

revision = "20270104_01_deletion"
down_revision = "20270103_01_suffix"
branch_labels = None
depends_on = None

_TS = sa.DateTime(timezone=True)


def upgrade() -> None:
    if "tenant_deletion" not in sa.inspect(op.get_bind()).get_table_names():
        op.create_table(
            "tenant_deletion",
            # no foreign key: this row stays after the customer is gone
            sa.Column("tenant_id", sa.Integer(), primary_key=True, autoincrement=False),
            sa.Column("name", sa.String(255), nullable=False),
            sa.Column("status", sa.String(20), nullable=False),
            sa.Column("previous_status", sa.String(20), nullable=False),
            sa.Column("requested_by", sa.String(255), nullable=False),
            sa.Column("requested_at", _TS, nullable=False),
            sa.Column("delete_after", _TS, nullable=False),
            sa.Column("purged_at", _TS, nullable=True),
            sa.Column("receipt", sa.JSON(), nullable=True),
        )


def downgrade() -> None:
    op.drop_table("tenant_deletion")
