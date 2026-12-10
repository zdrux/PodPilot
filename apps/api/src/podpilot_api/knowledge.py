from __future__ import annotations

from array import array
from collections.abc import Callable, Sequence
import json
import math
import re
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from uuid import uuid4

from sqlalchemy import Engine, delete, select, text
from sqlalchemy.orm import Session

from podpilot_api.models import KnowledgeChunk, KnowledgeChunkEmbedding, KnowledgeDocument

_HEADING = re.compile(r"^#{1,6}\s+(.+?)\s*$")
_TERMS = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{1,63}")

DEFAULT_VECTOR_MIN_SIMILARITY = 0.42
DEFAULT_RRF_K = 60
MAX_EMBEDDING_TEXT_CHARS = 2800
MAX_VECTOR_CANDIDATES = 5000


def knowledge_applies_to(
    *, target_cluster_ids_json: str, target_tags_json: str,
    cluster_id: str, cluster_tags: dict[str, str] | None = None,
) -> bool:
    try:
        target_ids = [str(item) for item in json.loads(target_cluster_ids_json or "[]")]
        target_tags = {
            str(key): str(value)
            for key, value in json.loads(target_tags_json or "{}").items()
        }
    except (TypeError, ValueError, AttributeError):
        return False
    normalized = {str(key): str(value) for key, value in (cluster_tags or {}).items()}
    return (
        (not target_ids and not target_tags)
        or cluster_id in target_ids
        or (bool(target_tags) and all(normalized.get(key) == value for key, value in target_tags.items()))
    )


@dataclass(frozen=True)
class KnowledgeSearchResult:
    chunk_id: str
    document_id: str
    logical_id: str
    version: int
    title: str
    heading: str | None
    content: str
    source: str
    source_type: str
    cluster_id: str
    target_cluster_ids: tuple[str, ...]
    target_tags: dict[str, str]
    namespace: str | None
    owner: str
    sensitivity: str
    rank: float
    similarity: float | None = None
    match_source: str = "lexical"


def pack_embedding(values: Sequence[float]) -> tuple[bytes, int]:
    """Validate, L2-normalize, and encode a vector as little-endian float32 bytes."""
    floats = [float(item) for item in values]
    if not floats:
        raise ValueError("Embedding vector must not be empty.")
    if any(not math.isfinite(item) for item in floats):
        raise ValueError("Embedding vector contains non-finite values.")
    norm = math.sqrt(math.fsum(item * item for item in floats))
    if norm <= 0.0:
        raise ValueError("Embedding vector must have non-zero magnitude.")
    normalized = array("f", (item / norm for item in floats))
    if sys.byteorder != "little":
        normalized.byteswap()
    return normalized.tobytes(), len(normalized)


def unpack_embedding(blob: bytes) -> array:
    """Decode little-endian float32 bytes into an array('f')."""
    if not blob or len(blob) % 4 != 0:
        raise ValueError("Invalid float32 embedding payload.")
    values = array("f")
    values.frombytes(blob)
    if sys.byteorder != "little":
        values.byteswap()
    return values


def _normalize_query_vector(values: Sequence[float]) -> array | None:
    try:
        blob, _ = pack_embedding(values)
        return unpack_embedding(blob)
    except (TypeError, ValueError):
        return None


def cosine_similarity(left: Sequence[float], right: Sequence[float]) -> float:
    """Dot product of two L2-normalized vectors (falls back to full cosine if unnormalized)."""
    if len(left) != len(right) or not left:
        return 0.0
    dot = math.fsum(a * b for a, b in zip(left, right))
    return max(-1.0, min(1.0, dot))


def chunk_embedding_text(*, title: str, heading: str | None, content: str) -> str:
    parts = [title.strip()]
    if heading and heading.strip():
        parts.append(heading.strip())
    if content and content.strip():
        parts.append(content.strip())
    return "\n\n".join(parts)[:MAX_EMBEDDING_TEXT_CHARS]


def ensure_knowledge_fts(engine: Engine) -> None:
    """Create the virtual index for test databases and verify FTS5 is available."""
    with engine.begin() as connection:
        connection.execute(text("""
            CREATE VIRTUAL TABLE IF NOT EXISTS knowledge_chunks_fts USING fts5(
                chunk_id UNINDEXED,
                title,
                heading,
                content,
                tokenize = 'porter unicode61'
            )
        """))


def chunk_markdown(content: str, *, max_chars: int = 2400) -> list[tuple[str | None, str]]:
    blocks = [block.strip() for block in re.split(r"\n\s*\n", content) if block.strip()]
    chunks: list[tuple[str | None, str]] = []
    heading: str | None = None
    pending: list[str] = []
    pending_chars = 0

    def flush() -> None:
        nonlocal pending, pending_chars
        if pending:
            chunks.append((heading, "\n\n".join(pending)))
            pending = []
            pending_chars = 0

    for block in blocks:
        match = _HEADING.match(block)
        if match:
            flush()
            heading = match.group(1)[:253]
            continue
        parts = [block[index:index + max_chars] for index in range(0, len(block), max_chars)]
        for part in parts:
            extra = len(part) + (2 if pending else 0)
            if pending and pending_chars + extra > max_chars:
                flush()
            pending.append(part)
            pending_chars += extra
    flush()
    return chunks or [(heading, content[:max_chars])]


def index_document(db_session: Session, document: KnowledgeDocument) -> list[KnowledgeChunk]:
    created_chunks: list[KnowledgeChunk] = []
    for position, (heading, content) in enumerate(chunk_markdown(document.content)):
        chunk = KnowledgeChunk(
            id=str(uuid4()),
            document_id=document.id,
            position=position,
            heading=heading,
            content=content,
            token_estimate=max(1, (len(content) + 3) // 4),
        )
        db_session.add(chunk)
        db_session.flush()
        db_session.execute(
            text("""
                INSERT INTO knowledge_chunks_fts(chunk_id, title, heading, content)
                VALUES (:chunk_id, :title, :heading, :content)
            """),
            {
                "chunk_id": chunk.id,
                "title": document.title,
                "heading": heading or "",
                "content": content,
            },
        )
        created_chunks.append(chunk)
    return created_chunks


def embed_document_chunks(
    db_session: Session,
    document: KnowledgeDocument,
    *,
    embedder: Callable[[list[str]], Sequence[Sequence[float]]],
    embedding_model: str,
    chunks: Sequence[KnowledgeChunk] | None = None,
) -> int:
    """Compute and store L2-normalized float32 embeddings for a document's chunks."""
    model_name = embedding_model.strip()[:253]
    if not model_name:
        return 0
    target_chunks = list(chunks) if chunks is not None else list(
        db_session.scalars(
            select(KnowledgeChunk)
            .where(KnowledgeChunk.document_id == document.id)
            .order_by(KnowledgeChunk.position.asc())
        )
    )
    if not target_chunks:
        return 0
    texts = [
        chunk_embedding_text(title=document.title, heading=chunk.heading, content=chunk.content)
        for chunk in target_chunks
    ]
    vectors = list(embedder(texts))
    if len(vectors) != len(target_chunks):
        raise ValueError(
            f"Embedding provider returned {len(vectors)} vectors for {len(target_chunks)} chunks."
        )
    now = datetime.now(timezone.utc)
    stored = 0
    for chunk, vector in zip(target_chunks, vectors):
        blob, dimensions = pack_embedding(vector)
        existing = db_session.get(KnowledgeChunkEmbedding, chunk.id)
        if existing is not None:
            existing.embedding_model = model_name
            existing.dimensions = dimensions
            existing.vector_blob = blob
            existing.created_at = now
        else:
            db_session.add(KnowledgeChunkEmbedding(
                chunk_id=chunk.id,
                embedding_model=model_name,
                dimensions=dimensions,
                vector_blob=blob,
                created_at=now,
            ))
        stored += 1
    db_session.flush()
    return stored


def backfill_missing_embeddings(
    db_session: Session,
    *,
    embedder: Callable[[list[str]], Sequence[Sequence[float]]],
    embedding_model: str,
    limit: int = 32,
) -> int:
    """Lazily embed current, enabled, reviewed chunks missing vectors for embedding_model."""
    model_name = embedding_model.strip()[:253]
    if not model_name:
        return 0
    rows = db_session.execute(
        select(KnowledgeChunk, KnowledgeDocument.title)
        .join(KnowledgeDocument, KnowledgeDocument.id == KnowledgeChunk.document_id)
        .outerjoin(KnowledgeChunkEmbedding, KnowledgeChunkEmbedding.chunk_id == KnowledgeChunk.id)
        .where(
            KnowledgeDocument.is_current.is_(True),
            KnowledgeDocument.is_enabled.is_(True),
            KnowledgeDocument.verification_state == "reviewed",
            (
                KnowledgeChunkEmbedding.chunk_id.is_(None)
                | (KnowledgeChunkEmbedding.embedding_model != model_name)
            ),
        )
        .limit(max(1, min(limit, 64)))
    ).all()
    if not rows:
        return 0
    texts = [
        chunk_embedding_text(title=str(title), heading=chunk.heading, content=chunk.content)
        for chunk, title in rows
    ]
    vectors = list(embedder(texts))
    if len(vectors) != len(rows):
        return 0
    now = datetime.now(timezone.utc)
    stored = 0
    for (chunk, _title), vector in zip(rows, vectors):
        blob, dimensions = pack_embedding(vector)
        existing = db_session.get(KnowledgeChunkEmbedding, chunk.id)
        if existing is not None:
            existing.embedding_model = model_name
            existing.dimensions = dimensions
            existing.vector_blob = blob
            existing.created_at = now
        else:
            db_session.add(KnowledgeChunkEmbedding(
                chunk_id=chunk.id,
                embedding_model=model_name,
                dimensions=dimensions,
                vector_blob=blob,
                created_at=now,
            ))
        stored += 1
    db_session.flush()
    return stored


def remove_document_from_index(db_session: Session, document_id: str) -> None:
    chunk_ids = list(db_session.scalars(
        select(KnowledgeChunk.id).where(KnowledgeChunk.document_id == document_id)
    ))
    if chunk_ids:
        db_session.execute(
            delete(KnowledgeChunkEmbedding).where(
                KnowledgeChunkEmbedding.chunk_id.in_(chunk_ids)
            )
        )
    db_session.execute(text("""
        DELETE FROM knowledge_chunks_fts
        WHERE chunk_id IN (
            SELECT id FROM knowledge_chunks WHERE document_id = :document_id
        )
    """), {"document_id": document_id})


def _fts_query(query: str) -> str | None:
    terms: list[str] = []
    for match in _TERMS.finditer(query):
        term = match.group(0).lower()
        if term not in terms:
            terms.append(term)
        if len(terms) == 16:
            break
    if not terms:
        return None
    return " OR ".join(f'"{term.replace(chr(34), chr(34) * 2)}"' for term in terms)


def _row_to_result(
    row: dict[str, object],
    *,
    cluster_id: str,
    normalized_tags: dict[str, str],
    similarity: float | None = None,
    match_source: str = "lexical",
) -> KnowledgeSearchResult | None:
    payload = dict(row)
    try:
        target_ids = tuple(str(item) for item in json.loads(
            str(payload.pop("target_cluster_ids_json") or "[]")
        ))
        target_tags = {
            str(key): str(value)
            for key, value in json.loads(str(payload.pop("target_tags_json") or "{}")).items()
        }
    except (TypeError, ValueError, AttributeError):
        return None
    if not knowledge_applies_to(
        target_cluster_ids_json=json.dumps(target_ids),
        target_tags_json=json.dumps(target_tags),
        cluster_id=cluster_id,
        cluster_tags=normalized_tags,
    ):
        return None
    payload.pop("vector_blob", None)
    payload.pop("dimensions", None)
    return KnowledgeSearchResult(
        **payload,
        target_cluster_ids=target_ids,
        target_tags=target_tags,
        similarity=similarity,
        match_source=match_source,
    )


def search_knowledge(
    db_session: Session,
    *,
    query: str,
    cluster_id: str,
    cluster_tags: dict[str, str] | None = None,
    namespace: str | None = None,
    include_restricted: bool = False,
    limit: int = 8,
    now: datetime | None = None,
    query_embedding: Sequence[float] | None = None,
    embedding_model: str | None = None,
    min_similarity: float = DEFAULT_VECTOR_MIN_SIMILARITY,
) -> list[KnowledgeSearchResult]:
    bounded_limit = max(1, min(limit, 20))
    candidate_limit = max(20, bounded_limit * 10)
    match_query = _fts_query(query)
    normalized_query_vec = (
        _normalize_query_vector(query_embedding)
        if query_embedding is not None and embedding_model
        else None
    )
    if not match_query and normalized_query_vec is None:
        return []

    current = now or datetime.now(timezone.utc)
    sensitivity_clause = "" if include_restricted else "AND d.sensitivity != 'restricted'"
    namespace_clause = (
        "AND (d.namespace IS NULL OR d.namespace = :namespace)"
        if namespace else "AND d.namespace IS NULL"
    )
    normalized_tags = {str(key): str(value) for key, value in (cluster_tags or {}).items()}

    lexical_results: list[KnowledgeSearchResult] = []
    if match_query:
        rows = db_session.execute(text(f"""
            SELECT c.id AS chunk_id, d.id AS document_id, d.logical_id, d.version,
                   d.title, c.heading, c.content, d.source, d.source_type,
                   d.cluster_id, d.target_cluster_ids_json, d.target_tags_json,
                   d.namespace, d.owner, d.sensitivity,
                   bm25(knowledge_chunks_fts, 0.0, 5.0, 2.0, 1.0) AS rank
            FROM knowledge_chunks_fts
            JOIN knowledge_chunks c ON c.id = knowledge_chunks_fts.chunk_id
            JOIN knowledge_documents d ON d.id = c.document_id
            WHERE knowledge_chunks_fts MATCH :query
              AND d.is_current = 1
              AND d.is_enabled = 1
              AND d.verification_state = 'reviewed'
              AND (d.expires_at IS NULL OR d.expires_at > :now)
              {namespace_clause}
              {sensitivity_clause}
            ORDER BY rank ASC, d.title ASC, c.position ASC
            LIMIT :candidate_limit
        """), {
            "query": match_query,
            "now": current,
            "cluster_id": cluster_id,
            "namespace": namespace,
            "candidate_limit": candidate_limit,
        }).mappings()
        for row in rows:
            item = _row_to_result(
                dict(row),
                cluster_id=cluster_id,
                normalized_tags=normalized_tags,
                similarity=None,
                match_source="lexical",
            )
            if item is not None:
                lexical_results.append(item)
                if len(lexical_results) >= candidate_limit:
                    break

    if normalized_query_vec is None or not embedding_model:
        return lexical_results[:bounded_limit]

    vector_rows = db_session.execute(text(f"""
        SELECT c.id AS chunk_id, d.id AS document_id, d.logical_id, d.version,
               d.title, c.heading, c.content, d.source, d.source_type,
               d.cluster_id, d.target_cluster_ids_json, d.target_tags_json,
               d.namespace, d.owner, d.sensitivity,
               e.vector_blob, e.dimensions
        FROM knowledge_chunk_embeddings e
        JOIN knowledge_chunks c ON c.id = e.chunk_id
        JOIN knowledge_documents d ON d.id = c.document_id
        WHERE e.embedding_model = :embedding_model
          AND e.dimensions = :dimensions
          AND d.is_current = 1
          AND d.is_enabled = 1
          AND d.verification_state = 'reviewed'
          AND (d.expires_at IS NULL OR d.expires_at > :now)
          {namespace_clause}
          {sensitivity_clause}
        LIMIT :max_vector_candidates
    """), {
        "embedding_model": embedding_model.strip()[:253],
        "dimensions": len(normalized_query_vec),
        "now": current,
        "namespace": namespace,
        "max_vector_candidates": MAX_VECTOR_CANDIDATES,
    }).mappings()

    scored_vectors: list[tuple[float, KnowledgeSearchResult]] = []
    for row in vector_rows:
        row_dict = dict(row)
        blob = row_dict.get("vector_blob")
        if not isinstance(blob, (bytes, bytearray)):
            continue
        try:
            chunk_vec = unpack_embedding(bytes(blob))
        except ValueError:
            continue
        sim = cosine_similarity(normalized_query_vec, chunk_vec)
        if sim < min_similarity:
            continue
        row_dict["rank"] = -sim
        item = _row_to_result(
            row_dict,
            cluster_id=cluster_id,
            normalized_tags=normalized_tags,
            similarity=round(sim, 4),
            match_source="vector",
        )
        if item is not None:
            scored_vectors.append((sim, item))

    if not scored_vectors:
        return lexical_results[:bounded_limit]

    scored_vectors.sort(key=lambda pair: (-pair[0], pair[1].title, pair[1].chunk_id))
    vector_results = [item for _, item in scored_vectors[:candidate_limit]]

    # Reciprocal Rank Fusion (RRF) merges lexical and semantic rankings cleanly.
    rrf_scores: dict[str, float] = {}
    by_chunk_id: dict[str, KnowledgeSearchResult] = {}
    similarities: dict[str, float] = {}
    sources: dict[str, set[str]] = {}

    for rank_idx, item in enumerate(lexical_results, start=1):
        rrf_scores[item.chunk_id] = rrf_scores.get(item.chunk_id, 0.0) + (1.0 / (DEFAULT_RRF_K + rank_idx))
        by_chunk_id[item.chunk_id] = item
        sources.setdefault(item.chunk_id, set()).add("lexical")

    for rank_idx, item in enumerate(vector_results, start=1):
        rrf_scores[item.chunk_id] = rrf_scores.get(item.chunk_id, 0.0) + (1.0 / (DEFAULT_RRF_K + rank_idx))
        by_chunk_id.setdefault(item.chunk_id, item)
        if item.similarity is not None:
            similarities[item.chunk_id] = item.similarity
        sources.setdefault(item.chunk_id, set()).add("vector")

    ordered_ids = sorted(
        rrf_scores,
        key=lambda cid: (-rrf_scores[cid], -(similarities.get(cid, -1.0)), by_chunk_id[cid].title),
    )[:bounded_limit]

    fused: list[KnowledgeSearchResult] = []
    for cid in ordered_ids:
        base = by_chunk_id[cid]
        matched = sources[cid]
        match_source = "hybrid" if len(matched) > 1 else next(iter(matched))
        fused.append(KnowledgeSearchResult(
            chunk_id=base.chunk_id,
            document_id=base.document_id,
            logical_id=base.logical_id,
            version=base.version,
            title=base.title,
            heading=base.heading,
            content=base.content,
            source=base.source,
            source_type=base.source_type,
            cluster_id=base.cluster_id,
            target_cluster_ids=base.target_cluster_ids,
            target_tags=base.target_tags,
            namespace=base.namespace,
            owner=base.owner,
            sensitivity=base.sensitivity,
            rank=round(-rrf_scores[cid], 6),
            similarity=similarities.get(cid),
            match_source=match_source,
        ))
    return fused


def knowledge_index_stats(
    db_session: Session,
    *,
    active_embedding_model: str | None = None,
) -> dict[str, object]:
    """Return bounded summary stats for the embedded SQLite FTS5 + vector index."""
    rows = db_session.execute(
        select(
            KnowledgeChunk.document_id,
            KnowledgeChunk.id,
            KnowledgeChunkEmbedding.embedding_model,
            KnowledgeChunkEmbedding.dimensions,
            KnowledgeChunkEmbedding.vector_blob,
        )
        .join(KnowledgeDocument, KnowledgeDocument.id == KnowledgeChunk.document_id)
        .outerjoin(KnowledgeChunkEmbedding, KnowledgeChunkEmbedding.chunk_id == KnowledgeChunk.id)
        .where(KnowledgeDocument.is_current.is_(True))
    ).all()

    total_chunks = len(rows)
    embedded_chunks = 0
    matching_model_chunks = 0
    total_vector_bytes = 0
    dimensions_seen: set[int] = set()
    models_seen: set[str] = set()
    per_document: dict[str, dict[str, object]] = {}

    for doc_id, _chunk_id, emb_model, dims, blob in rows:
        entry = per_document.setdefault(
            str(doc_id),
            {"chunks": 0, "embedded": 0, "matching": 0, "dimensions": None, "embedding_model": None},
        )
        entry["chunks"] = int(entry["chunks"]) + 1
        if emb_model and dims and blob:
            embedded_chunks += 1
            total_vector_bytes += len(blob)
            dimensions_seen.add(int(dims))
            models_seen.add(str(emb_model))
            entry["embedded"] = int(entry["embedded"]) + 1
            entry["dimensions"] = int(dims)
            entry["embedding_model"] = str(emb_model)
            if active_embedding_model and str(emb_model) == active_embedding_model:
                matching_model_chunks += 1
                entry["matching"] = int(entry["matching"]) + 1

    if active_embedding_model:
        if total_chunks == 0:
            mode = "hybrid_ready"
            mode_label = "Hybrid ready (FTS5 + Vector)"
        elif matching_model_chunks == total_chunks:
            mode = "hybrid_active"
            mode_label = "Hybrid (FTS5 + Vector)"
        else:
            mode = "hybrid_pending"
            mode_label = "Hybrid (syncing on next search)"
    else:
        mode = "lexical_only"
        mode_label = "Lexical only (FTS5)"

    return {
        "mode": mode,
        "mode_label": mode_label,
        "active_embedding_model": active_embedding_model,
        "indexed_models": sorted(models_seen),
        "dimensions": sorted(dimensions_seen),
        "total_chunks": total_chunks,
        "embedded_chunks": embedded_chunks,
        "matching_model_chunks": matching_model_chunks,
        "vector_bytes": total_vector_bytes,
        "min_similarity": DEFAULT_VECTOR_MIN_SIMILARITY,
        "per_document": per_document,
    }
