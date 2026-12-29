"""integration synchronization and indicator origin

Revision ID: 20261229_02_intsync
Revises: 20261229_01_vault

Idempotent on purpose: the application runs ``Base.metadata.create_all`` at
startup, so the tables may already exist when Alembic runs.
"""
from alembic import op
import sqlalchemy as sa

revision = "20261229_02_intsync"
down_revision = "20261229_01_vault"
branch_labels = None
depends_on = None

_TS = sa.DateTime(timezone=True)
_INDEXES = {
    "integration_sync": [("ix_integration_sync_next", ["next_run_at"])],
    "observable_source": [("ix_observable_source_observable", ["observable_id"]),
                          ("ix_observable_source_event", ["connection_id", "event_ref"]),
                          ("ix_observable_source_tenant", ["tenant_id"])],
}


def _fk(target: str) -> sa.ForeignKey:
    return sa.ForeignKey(target, ondelete="CASCADE")


def upgrade() -> None:
    bind = op.get_bind()
    if not sa.inspect(bind).has_table("integration_sync"):
        op.create_table(
            "integration_sync",
            sa.Column("connection_id", sa.Integer(), _fk("integration_connections.id"), primary_key=True),
            sa.Column("tenant_id", sa.Integer(), _fk("tenants.id"), nullable=False),
            sa.Column("secret_refs", sa.JSON(), nullable=False),
            sa.Column("progress", sa.JSON(), nullable=False),
            sa.Column("cursor", sa.BigInteger(), nullable=False),
            sa.Column("next_run_at", _TS, nullable=True),
            sa.Column("lease_until", _TS, nullable=True),
            sa.Column("last_success_at", _TS, nullable=True),
            sa.Column("last_full_at", _TS, nullable=True),
            sa.Column("failures", sa.Integer(), nullable=False),
            sa.Column("error_code", sa.String(60), nullable=True),
            sa.Column("result", sa.JSON(), nullable=False),
            sa.Column("updated_at", _TS, nullable=False),
        )
    if not sa.inspect(bind).has_table("observable_source"):
        op.create_table(
            "observable_source",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("tenant_id", sa.Integer(), _fk("tenants.id"), nullable=False),
            sa.Column("connection_id", sa.Integer(), _fk("integration_connections.id"), nullable=False),
            sa.Column("observable_id", sa.Integer(), _fk("observables.id"), nullable=False),
            sa.Column("source", sa.String(60), nullable=False),
            sa.Column("external_id", sa.String(80), nullable=False),
            sa.Column("event_ref", sa.String(80), nullable=False),
            sa.Column("data", sa.JSON(), nullable=False),
            sa.Column("seen_run", sa.String(32), nullable=False),
            sa.Column("withdrawn_at", _TS, nullable=True),
            sa.Column("first_seen_at", _TS, nullable=False),
            sa.UniqueConstraint("connection_id", "external_id", "observable_id", name="uq_observable_source"),
        )
    for table, indexes in _INDEXES.items():
        existing = {i["name"] for i in sa.inspect(bind).get_indexes(table)}
        for name, columns in indexes:
            if name not in existing:
                op.create_index(name, table, columns)


def downgrade() -> None:
    op.drop_table("observable_source")
    op.drop_table("integration_sync")
