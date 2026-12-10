from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

from alembic import command
from alembic.config import Config
import pytest
from sqlalchemy import create_engine, inspect, select
from sqlalchemy.orm import Session

from podpilot_api.knowledge import (
    backfill_missing_embeddings,
    cosine_similarity,
    embed_document_chunks,
    ensure_knowledge_fts,
    index_document,
    pack_embedding,
    remove_document_from_index,
    search_knowledge,
    unpack_embedding,
)
from podpilot_api.models import Base, KnowledgeChunkEmbedding, KnowledgeDocument


def _make_memory_db(tmp_path: Path):
    engine = create_engine(f"sqlite:///{tmp_path / 'knowledge.db'}")
    Base.metadata.create_all(engine)
    ensure_knowledge_fts(engine)
    return engine


def _add_doc(
    db: Session,
    *,
    title: str,
    content: str,
    target_cluster_ids: list[str] | None = None,
    target_tags: dict[str, str] | None = None,
    namespace: str | None = None,
    sensitivity: str = "internal",
) -> KnowledgeDocument:
    now = datetime.now(timezone.utc)
    doc = KnowledgeDocument(
        id=str(uuid4()),
        logical_id=str(uuid4()),
        version=1,
        created_at=now,
        created_by="admin",
        title=title,
        content=content,
        source="Cluster memory",
        source_type="cluster_fact",
        cluster_id=(target_cluster_ids[0] if target_cluster_ids else "*"),
        target_cluster_ids_json=json.dumps(target_cluster_ids or []),
        target_tags_json=json.dumps(target_tags or {}),
        namespace=namespace,
        owner="admin",
        verification_state="reviewed",
        sensitivity=sensitivity,
        is_enabled=True,
        is_current=True,
        content_sha256="a" * 64,
    )
    db.add(doc)
    db.flush()
    index_document(db, doc)
    return doc


def test_pack_unpack_and_cosine_similarity():
    blob, dims = pack_embedding([3.0, 4.0, 0.0])
    assert dims == 3
    vec = unpack_embedding(blob)
    assert len(vec) == 3
    assert pytest.approx(vec[0], rel=1e-5) == 0.6
    assert pytest.approx(vec[1], rel=1e-5) == 0.8
    assert pytest.approx(cosine_similarity(vec, vec), rel=1e-5) == 1.0

    with pytest.raises(ValueError):
        pack_embedding([])
    with pytest.raises(ValueError):
        pack_embedding([0.0, 0.0, 0.0])
    with pytest.raises(ValueError):
        pack_embedding([float("nan"), 1.0])


def test_hybrid_vector_search_bridges_vocabulary_gap_and_respects_cluster_binding(tmp_path: Path):
    engine = _make_memory_db(tmp_path)

    # Synthetic 4-dim semantic space:
    # dim 0 = TLS/connectivity/503, dim 1 = storage/PVC, dim 2 = Kafka, dim 3 = DNS
    def fake_embedder(texts: list[str]) -> list[list[float]]:
        vectors: list[list[float]] = []
        for text in texts:
            lower = text.lower()
            if "pkcs12" in lower or "serving-cert" in lower or "503" in lower:
                vectors.append([0.95, 0.05, 0.0, 0.0])
            elif "pvc" in lower or "storage" in lower:
                vectors.append([0.0, 0.98, 0.02, 0.0])
            else:
                vectors.append([0.0, 0.0, 0.0, 1.0])
        return vectors

    with Session(engine) as db:
        cert_doc = _add_doc(
            db,
            title="OpenShift serving-cert PKCS12 rotation",
            content=(
                "Some services convert the service-ca keypair into a PKCS12 keystore. "
                "Compare the current certificate notBefore date with the pod startTime."
            ),
            target_cluster_ids=["cluster-b"],
        )
        storage_doc = _add_doc(
            db,
            title="StorageClass resize policy",
            content="PersistentVolumeClaims require online expansion support.",
            target_cluster_ids=["cluster-b"],
        )
        embed_document_chunks(
            db, cert_doc, embedder=fake_embedder, embedding_model="text-embedding-test"
        )
        embed_document_chunks(
            db, storage_doc, embedder=fake_embedder, embedding_model="text-embedding-test"
        )
        db.commit()

        # Pure lexical search misses when prompt only mentions HTTP 503 connectivity
        lexical_only = search_knowledge(
            db,
            query="App A is getting HTTP 503 calling App B",
            cluster_id="cluster-b",
        )
        assert lexical_only == []

        # Hybrid search finds the PKCS12 note on cluster-b via vector similarity
        query_vec = fake_embedder(["App A is getting HTTP 503 calling App B"])[0]
        hybrid = search_knowledge(
            db,
            query="App A is getting HTTP 503 calling App B",
            cluster_id="cluster-b",
            query_embedding=query_vec,
            embedding_model="text-embedding-test",
        )
        assert len(hybrid) == 1
        assert hybrid[0].document_id == cert_doc.id
        assert hybrid[0].match_source == "vector"
        assert hybrid[0].similarity is not None and hybrid[0].similarity > 0.9

        # Cluster-binding still isolates cluster-a from cluster-b notes
        wrong_cluster = search_knowledge(
            db,
            query="App A is getting HTTP 503 calling App B",
            cluster_id="cluster-a",
            query_embedding=query_vec,
            embedding_model="text-embedding-test",
        )
        assert wrong_cluster == []

        # Unrelated query below min_similarity returns empty (0 tokens consumed)
        unrelated_vec = fake_embedder(["CoreDNS NXDOMAIN resolution"])[0]
        unrelated = search_knowledge(
            db,
            query="CoreDNS NXDOMAIN resolution",
            cluster_id="cluster-b",
            query_embedding=unrelated_vec,
            embedding_model="text-embedding-test",
        )
        assert unrelated == []

        # Query matching BOTH lexical and vector returns match_source == "hybrid"
        both = search_knowledge(
            db,
            query="serving-cert PKCS12 503",
            cluster_id="cluster-b",
            query_embedding=query_vec,
            embedding_model="text-embedding-test",
        )
        assert len(both) == 1
        assert both[0].match_source == "hybrid"


def test_backfill_and_remove_document_cleans_embeddings(tmp_path: Path):
    engine = _make_memory_db(tmp_path)
    with Session(engine) as db:
        doc = _add_doc(
            db,
            title="Cluster B egress proxy",
            content="All outbound calls traverse the corporate egress proxy.",
            target_cluster_ids=["cluster-b"],
        )
        db.commit()

        count = backfill_missing_embeddings(
            db,
            embedder=lambda texts: [[1.0, 0.0] for _ in texts],
            embedding_model="embed-v1",
        )
        db.commit()
        assert count == 1
        assert len(list(db.scalars(select(KnowledgeChunkEmbedding)))) == 1

        # Re-running backfill for the same model is a no-op
        assert backfill_missing_embeddings(
            db,
            embedder=lambda texts: [[1.0, 0.0] for _ in texts],
            embedding_model="embed-v1",
        ) == 0

        # Switching embedding model re-embeds existing chunks
        assert backfill_missing_embeddings(
            db,
            embedder=lambda texts: [[0.0, 1.0, 0.0] for _ in texts],
            embedding_model="embed-v2",
        ) == 1
        db.commit()
        row = db.scalars(select(KnowledgeChunkEmbedding)).one()
        assert row.embedding_model == "embed-v2"
        assert row.dimensions == 3

        remove_document_from_index(db, doc.id)
        db.commit()
        assert list(db.scalars(select(KnowledgeChunkEmbedding))) == []


def test_migration_0031_knowledge_embeddings_roundtrip(tmp_path: Path, monkeypatch):
    from podpilot_api.settings import get_settings

    db_path = tmp_path / "alembic.db"
    db_url = f"sqlite:///{db_path}"
    monkeypatch.setenv("PODPILOT_DATABASE_URL", db_url)
    get_settings.cache_clear()
    try:
        cfg = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
        cfg.set_main_option("sqlalchemy.url", db_url)
        command.upgrade(cfg, "0031_knowledge_embeddings")

        engine = create_engine(db_url)
        assert "knowledge_chunk_embeddings" in inspect(engine).get_table_names()

        command.downgrade(cfg, "0030_requester_write_approval")
        assert "knowledge_chunk_embeddings" not in inspect(engine).get_table_names()

        command.upgrade(cfg, "head")
        assert "knowledge_chunk_embeddings" in inspect(engine).get_table_names()
        engine.dispose()
    finally:
        get_settings.cache_clear()


def test_improve_knowledge_draft_redacts_and_returns_structured_markdown(tmp_path: Path):
    import re
    from fastapi.testclient import TestClient

    from podpilot_api.auth import Role, StaticRoleResolver
    from podpilot_api.main import create_app
    from podpilot_api.model_provider import MemoryDraftImprovement
    from podpilot_api.models import ModelProfile
    from podpilot_api.settings import Settings

    db_path = tmp_path / "improve.db"
    setup_engine = create_engine(f"sqlite:///{db_path}")
    Base.metadata.create_all(setup_engine)
    ensure_knowledge_fts(setup_engine)
    setup_engine.dispose()
    settings = Settings(
        data_dir=tmp_path,
        database_url=f"sqlite:///{db_path}",
        auth_mode="proxy",
        role_investigator_groups=[],
        role_read_write_groups=[],
        role_breakglass_groups=[],
    )
    captured_contexts: list[dict[str, object]] = []

    class FakeImproveProvider:
        def improve_memory_draft(self, profile, api_key, context):
            captured_contexts.append(context)
            return MemoryDraftImprovement(
                title="503 / TLS failures from rotated serving-cert PKCS12 keystores",
                content=(
                    "## Symptoms\nCallers receive HTTP 503.\n\n"
                    "## What to check\nCompare Secret notBefore against Pod startTime."
                ),
            )

    class FakeCreds:
        def get(self, key):
            return "test-model-key"

    app = create_app(
        settings=settings,
        role_resolver=StaticRoleResolver({"ada": Role.BREAKGLASS}),
        model_provider=FakeImproveProvider(),
        credential_store=FakeCreds(),
    )
    with TestClient(app, base_url="https://testserver") as client:
        with Session(app.state.engine) as db:
            now = datetime.now(timezone.utc)
            db.add(ModelProfile(
                id=1,
                updated_at=now,
                updated_by="ada",
                provider_label="Test LLM",
                api_type="chat-completions",
                base_url="https://models.example.test/v1",
                chat_model="test-model",
                credential_key="profile_1",
                tls_mode="system",
                timeout_seconds=180.0,
                max_output_tokens=16000,
                is_active=True,
                status="ready",
                capabilities_json=json.dumps({"reachable": True, "authenticated": True, "model_available": True, "structured_output": True}),
            ))
            db.commit()

        page = client.get("/memory", headers={"x-forwarded-user": "ada"})
        assert page.status_code == 200
        assert "Improve draft" in page.text
        assert "Writing tips for better retrieval" in page.text
        assert '<select name="source_type">' not in page.text
        csrf = re.search(r'name="podpilot-csrf" content="([^"]+)"', page.text).group(1)

        resp = client.post(
            "/api/v1/knowledge/improve",
            headers={"x-forwarded-user": "ada", "x-podpilot-csrf": csrf},
            data={
                "title": "",
                "content": "App gets 503 with Authorization: Bearer super-secret-token-123456 when cert rotates.",
            },
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["status"] == "improved"
        assert "PKCS12" in body["title"]
        assert "## Symptoms" in body["content"]
        # Secret must be redacted BEFORE reaching the model provider
        assert "super-secret-token-123456" not in str(captured_contexts[0])
