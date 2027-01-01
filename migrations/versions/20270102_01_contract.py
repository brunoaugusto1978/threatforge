"""contracted domains and use of each month

Revision ID: 20270102_01_contract
Revises: 20270101_01_account
"""
from alembic import op
import sqlalchemy as sa

revision = "20270102_01_contract"
down_revision = "20270101_01_account"
branch_labels = None
depends_on = None

_TS = sa.DateTime(timezone=True)


def upgrade() -> None:
    tables = set(sa.inspect(op.get_bind()).get_table_names())
    if "tenant_contract" not in tables:
        op.create_table(
            "tenant_contract",
            sa.Column("tenant_id", sa.Integer(), sa.ForeignKey("tenants.id", ondelete="CASCADE"),
                      primary_key=True, autoincrement=False),
            sa.Column("domains", sa.Integer(), nullable=False),
            sa.Column("price_cents", sa.Integer(), nullable=True),
            sa.Column("extra_cents", sa.Integer(), nullable=True),
            sa.Column("currency", sa.String(3), nullable=False),
            sa.Column("updated_by", sa.String(255), nullable=False),
            sa.Column("updated_at", _TS, nullable=False),
        )
    if "tenant_usage" not in tables:
        op.create_table(
            "tenant_usage",
            sa.Column("tenant_id", sa.Integer(), sa.ForeignKey("tenants.id", ondelete="CASCADE"),
                      primary_key=True, autoincrement=False),
            sa.Column("month", sa.String(7), primary_key=True),
            sa.Column("domains", sa.Integer(), nullable=False),
            sa.Column("names", sa.Text(), nullable=False),
            sa.Column("contracted", sa.Integer(), nullable=True),
            sa.Column("price_cents", sa.Integer(), nullable=True),
            sa.Column("extra_cents", sa.Integer(), nullable=True),
            sa.Column("currency", sa.String(3), nullable=True),
            sa.Column("measured_at", _TS, nullable=False),
        )


def downgrade() -> None:
    op.drop_table("tenant_usage")
    op.drop_table("tenant_contract")
