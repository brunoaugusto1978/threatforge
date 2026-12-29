"""page analysis in the continuous brand monitoring

Revision ID: 20261229_04_monpages
Revises: 20261229_03_brandmon

Off for monitors that already exist: opening a page shows the address of this
server to the site, so somebody has to choose it.
"""
from alembic import op
import sqlalchemy as sa

revision = "20261229_04_monpages"
down_revision = "20261229_03_brandmon"
branch_labels = None
depends_on = None


def upgrade() -> None:
    columns = {c["name"] for c in sa.inspect(op.get_bind()).get_columns("brand_monitor")}
    if "analyze_pages" not in columns:
        op.add_column("brand_monitor", sa.Column(
            "analyze_pages", sa.Boolean(), nullable=False, server_default=sa.false()))


def downgrade() -> None:
    op.drop_column("brand_monitor", "analyze_pages")
