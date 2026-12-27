"""phishing analysis and takedown tables

Revision ID: 20261227_01_phishing
Revises: 20260718_01_tgcoll

Idempotent on purpose: the application runs ``Base.metadata.create_all`` at
startup, so the tables may already exist when Alembic runs.
"""
from alembic import op
import sqlalchemy as sa

revision = "20261227_01_phishing"
down_revision = "20260718_01_tgcoll"
branch_labels = None
depends_on = None

_TS = sa.DateTime(timezone=True)
_INDEXES = {
    "phishing_analysis": (
        ("ix_phishing_tenant_created", ["tenant_id", "created_at"]),
        ("ix_phishing_tenant_verdict", ["tenant_id", "verdict"]),
        ("ix_phishing_brand", ["brand_id"]),
        ("ix_phishing_case", ["case_id"]),
    ),
    "takedown_request": (
        ("ix_takedown_tenant_status", ["tenant_id", "status"]),
        ("ix_takedown_analysis", ["analysis_id"]),
        ("ix_takedown_next_check", ["next_check_at"]),
    ),
}


def _fk(target: str, ondelete: str):
    return sa.ForeignKey(target, ondelete=ondelete)


def upgrade() -> None:
    bind = op.get_bind()
    if not sa.inspect(bind).has_table("phishing_analysis"):
        op.create_table(
            "phishing_analysis",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("tenant_id", sa.Integer(), _fk("tenants.id", "CASCADE"), nullable=False),
            sa.Column("brand_id", sa.Integer(), _fk("brands.id", "SET NULL"), nullable=True),
            sa.Column("case_id", sa.Integer(), _fk("investigation_cases.id", "SET NULL"), nullable=True),
            sa.Column("brand_name", sa.String(255), nullable=False),
            sa.Column("url", sa.String(2048), nullable=False),
            sa.Column("final_url", sa.String(2048), nullable=False),
            sa.Column("host", sa.String(255), nullable=False),
            sa.Column("ip", sa.String(64), nullable=False),
            sa.Column("http_status", sa.Integer(), nullable=False),
            sa.Column("verdict", sa.String(20), nullable=False),
            sa.Column("score", sa.Integer(), nullable=False),
            sa.Column("factors", sa.JSON(), nullable=False),
            sa.Column("evidence", sa.JSON(), nullable=False),
            sa.Column("content_sha256", sa.String(64), nullable=False),
            sa.Column("error_code", sa.String(40), nullable=False),
            sa.Column("created_by", sa.String(255), nullable=True),
            sa.Column("created_at", _TS, nullable=False),
        )
    if not sa.inspect(bind).has_table("takedown_request"):
        op.create_table(
            "takedown_request",
            sa.Column("id", sa.Integer(), primary_key=True),
            sa.Column("tenant_id", sa.Integer(), _fk("tenants.id", "CASCADE"), nullable=False),
            sa.Column("analysis_id", sa.Integer(), _fk("phishing_analysis.id", "CASCADE"), nullable=False),
            sa.Column("brand_id", sa.Integer(), _fk("brands.id", "SET NULL"), nullable=True),
            sa.Column("url", sa.String(2048), nullable=False),
            sa.Column("host", sa.String(255), nullable=False),
            sa.Column("status", sa.String(20), nullable=False),
            sa.Column("contacts", sa.JSON(), nullable=False),
            sa.Column("notice_subject", sa.String(250), nullable=False),
            sa.Column("notice_body", sa.Text(), nullable=False),
            sa.Column("notify_count", sa.Integer(), nullable=False),
            sa.Column("last_notified_at", _TS, nullable=True),
            sa.Column("last_checked_at", _TS, nullable=True),
            sa.Column("last_outcome", sa.String(20), nullable=False),
            sa.Column("offline_since", _TS, nullable=True),
            sa.Column("monitor_until", _TS, nullable=True),
            sa.Column("next_check_at", _TS, nullable=True),
            sa.Column("history", sa.JSON(), nullable=False),
            sa.Column("created_by", sa.String(255), nullable=True),
            sa.Column("created_at", _TS, nullable=False),
            sa.Column("updated_at", _TS, nullable=False),
            sa.CheckConstraint(
                "status IN ('draft','notified','removed','reappeared','closed','cancelled')",
                name="ck_takedown_status"),
        )
    for table, indexes in _INDEXES.items():
        existing = {i["name"] for i in sa.inspect(bind).get_indexes(table)}
        for name, columns in indexes:
            if name not in existing:
                op.create_index(name, table, columns)


def downgrade() -> None:
    op.drop_table("takedown_request")
    op.drop_table("phishing_analysis")
