"""what an integration that sends has already delivered

Revision ID: 20261230_01_outbound
Revises: 20261229_04_monpages
"""
from alembic import op
import sqlalchemy as sa

revision = "20261230_01_outbound"
down_revision = "20261229_04_monpages"
branch_labels = None
depends_on = None

TABLE = "integration_outbound"
_TS = sa.DateTime(timezone=True)


def upgrade() -> None:
    bind = op.get_bind()
    if not sa.inspect(bind).has_table(TABLE):
        op.create_table(
            TABLE,
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("tenant_id", sa.Integer(), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False),
            sa.Column("connection_id", sa.Integer(),
                      sa.ForeignKey("integration_connections.id", ondelete="CASCADE"), nullable=False),
            sa.Column("observable_id", sa.Integer(), sa.ForeignKey("observables.id", ondelete="SET NULL"),
                      nullable=True),
            sa.Column("reference", sa.String(60), nullable=False),
            sa.Column("type", sa.String(20), nullable=False),
            sa.Column("value", sa.String(2048), nullable=False),
            sa.Column("state", sa.String(40), nullable=False),
            sa.Column("created_at", _TS, nullable=False),
            sa.Column("sent_at", _TS, nullable=False),
            sa.UniqueConstraint("connection_id", "reference", name="uq_integration_outbound"),
        )
    existing = {i["name"] for i in sa.inspect(bind).get_indexes(TABLE)}
    for name, column in (("ix_integration_outbound_observable", "observable_id"),
                         ("ix_integration_outbound_tenant", "tenant_id")):
        if name not in existing:
            op.create_index(name, TABLE, [column])


def downgrade() -> None:
    op.drop_table(TABLE)
