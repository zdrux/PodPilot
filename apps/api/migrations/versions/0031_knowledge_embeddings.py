"""Add SQLite vector embedding storage for curated cluster memory chunks.

Revision ID: 0031_knowledge_embeddings
Revises: 0030_requester_write_approval
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0031_knowledge_embeddings"
down_revision: str | None = "0030_requester_write_approval"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "knowledge_chunk_embeddings",
        sa.Column(
            "chunk_id",
            sa.String(36),
            sa.ForeignKey("knowledge_chunks.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("embedding_model", sa.String(253), nullable=False),
        sa.Column("dimensions", sa.Integer(), nullable=False),
        sa.Column("vector_blob", sa.LargeBinary(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index(
        "ix_knowledge_chunk_embeddings_embedding_model",
        "knowledge_chunk_embeddings",
        ["embedding_model"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_knowledge_chunk_embeddings_embedding_model",
        table_name="knowledge_chunk_embeddings",
    )
    op.drop_table("knowledge_chunk_embeddings")
