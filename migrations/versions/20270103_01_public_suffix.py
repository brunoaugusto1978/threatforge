"""public suffix list updated without a new version

Revision ID: 20270103_01_suffix
Revises: 20270102_01_contract
"""
from alembic import op
import sqlalchemy as sa

revision = "20270103_01_suffix"
down_revision = "20270102_01_contract"
branch_labels = None
depends_on = None


def upgrade() -> None:
    if "public_suffix_list" not in sa.inspect(op.get_bind()).get_table_names():
        op.create_table(
            "public_suffix_list",
            sa.Column("id", sa.Integer(), primary_key=True, autoincrement=False),
            sa.Column("content", sa.Text(), nullable=True),
            sa.Column("digest", sa.String(64), nullable=True),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("next_check_at", sa.DateTime(timezone=True), nullable=False),
        )


def downgrade() -> None:
    op.drop_table("public_suffix_list")
