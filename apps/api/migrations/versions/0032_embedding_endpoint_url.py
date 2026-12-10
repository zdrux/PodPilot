"""Add optional separate embeddings endpoint URL and credential key to model_profiles.

Revision ID: 0032_embedding_endpoint_url
Revises: 0031_knowledge_embeddings
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0032_embedding_endpoint_url"
down_revision: str | None = "0031_knowledge_embeddings"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("model_profiles") as batch_op:
        batch_op.add_column(sa.Column("embedding_base_url", sa.String(2048), nullable=True))
        batch_op.add_column(sa.Column("embedding_credential_key", sa.String(253), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("model_profiles") as batch_op:
        batch_op.drop_column("embedding_credential_key")
        batch_op.drop_column("embedding_base_url")
