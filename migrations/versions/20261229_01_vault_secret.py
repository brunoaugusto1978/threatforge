"""encrypted secret vault

Revision ID: 20261229_01_vault
Revises: 20261227_01_phishing

Idempotent on purpose: the application runs ``Base.metadata.create_all`` at
startup, so the table may already exist when Alembic runs.
"""
from alembic import op
import sqlalchemy as sa

revision = "20261229_01_vault"
down_revision = "20261227_01_phishing"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    if not sa.inspect(bind).has_table("vault_secret"):
        op.create_table(
            "vault_secret",
            sa.Column("id", sa.String(32), primary_key=True),
            sa.Column("tenant_id", sa.Integer(), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
            sa.Column("scope", sa.String(80), nullable=False),
            sa.Column("name", sa.String(80), nullable=False),
            sa.Column("key_id", sa.String(16), nullable=False),
            sa.Column("sealed", sa.LargeBinary(), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        )
    if "ix_vault_tenant" not in {i["name"] for i in sa.inspect(bind).get_indexes("vault_secret")}:
        op.create_index("ix_vault_tenant", "vault_secret", ["tenant_id"])


def downgrade() -> None:
    op.drop_table("vault_secret")
