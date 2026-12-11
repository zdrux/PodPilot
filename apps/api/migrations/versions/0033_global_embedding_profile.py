"""Add global singleton embedding_profiles table for Cluster Memory embeddings.

Revision ID: 0033_global_embedding_profile
Revises: 0032_embedding_endpoint_url
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0033_global_embedding_profile"
down_revision: str | None = "0032_embedding_endpoint_url"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "embedding_profiles",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("base_url", sa.String(2048), nullable=False),
        sa.Column("embedding_model", sa.String(253), nullable=False),
        sa.Column("credential_key", sa.String(253), nullable=True),
        sa.Column("tls_mode", sa.String(32), nullable=False, server_default="system"),
        sa.Column("custom_ca_pem", sa.Text(), nullable=True),
        sa.Column("timeout_seconds", sa.Float(), nullable=False, server_default="30.0"),
        sa.Column("status", sa.String(32), nullable=False, server_default="not_tested"),
        sa.Column("dimensions", sa.Integer(), nullable=True),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column("last_probe_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("updated_by", sa.String(253), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("embedding_profiles")
