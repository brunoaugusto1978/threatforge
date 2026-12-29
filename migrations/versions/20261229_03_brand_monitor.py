"""continuous brand monitoring

Revision ID: 20261229_03_brandmon
Revises: 20261229_02_intsync

Idempotent on purpose: the application runs ``Base.metadata.create_all`` at
startup, so the table may already exist when Alembic runs.
"""
from alembic import op
import sqlalchemy as sa

revision = "20261229_03_brandmon"
down_revision = "20261229_02_intsync"
branch_labels = None
depends_on = None

_TS = sa.DateTime(timezone=True)


def upgrade() -> None:
    bind = op.get_bind()
    if not sa.inspect(bind).has_table("brand_monitor"):
        op.create_table(
            "brand_monitor",
            sa.Column("brand_id", sa.Integer(), sa.ForeignKey("brands.id", ondelete="CASCADE"), primary_key=True),
            sa.Column("tenant_id", sa.Integer(), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
            sa.Column("enabled", sa.Boolean(), nullable=False),
            sa.Column("interval_hours", sa.Integer(), nullable=False),
            sa.Column("next_run_at", _TS, nullable=True),
            sa.Column("lease_until", _TS, nullable=True),
            sa.Column("last_success_at", _TS, nullable=True),
            sa.Column("failures", sa.Integer(), nullable=False),
            sa.Column("error_code", sa.String(60), nullable=True),
            sa.Column("result", sa.JSON(), nullable=False),
            sa.Column("updated_at", _TS, nullable=False),
        )
    if "ix_brand_monitor_next" not in {i["name"] for i in sa.inspect(bind).get_indexes("brand_monitor")}:
        op.create_index("ix_brand_monitor_next", "brand_monitor", ["next_run_at"])


def downgrade() -> None:
    op.drop_table("brand_monitor")
