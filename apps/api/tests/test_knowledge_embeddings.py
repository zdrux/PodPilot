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


def test_lexical_search_rejects_stopword_and_generic_platform_false_positives(tmp_path: Path):
    engine = _make_memory_db(tmp_path)
    with Session(engine) as db:
        sm3_doc = _add_doc(
            db,
            title="Openshift Service Mesh 3 (OSSM 3 / OSSM3 / Sail Operator / Istio) Detection",
            content=(
                "## SM3 vs SM2 Namespace Membership (ServiceMeshMember is SM2 Only)\n\n"
                "Clusters may run both Service Mesh 2 (SM2 / OSSM2) and Service Mesh 3 (SM3 / OSSM3) side by side. "
                "Never use ServiceMeshMember or ServiceMeshMemberRoll (maistra.io) to determine SM3 membership — "
                "those CRs belong strictly to SM2.\n\n"
                "To check whether a namespace belongs to SM3 (Sail Operator / Istio):\n"
                "1. Check Namespace labels: oc get ns <namespace> --show-labels\n"
                "3. Verify live sidecar enrollment in the namespace: oc get pods -n <namespace>\n\n"
                "## Detecting SM3 / OSSM3 vs SM2 on a Cluster\n\n"
                "OpenShift Service Mesh 3 uses Sail Operator (sailoperator.io), NOT legacy SM2 / Maistra APIs. "
                "Existing smcp / ServiceMeshMember objects only prove SM2."
            ),
        )
        db.commit()

        # Exact regression case: Prometheus retention question containing "only" and a PromQL metric name
        retention_hits = search_knowledge(
            db,
            query=(
                "we're only seeing metrics from 2days ago (Dec 9th); do you know why we don't have older metrics?\n"
                'histogram_quantile(0.50, sum by (le, destination_service_name) '
                '(rate(istio_request_duration_milliseconds_bucket{destination_service_namespace="tm-vault-pte"}[5m])))'
            ),
            cluster_id="cluster-a",
        )
        assert retention_hits == []

        # Unrelated question sharing only generic Kubernetes words ("pod", "namespace")
        unrelated_k8s_hits = search_knowledge(
            db,
            query="Why is my pod in namespace billing crashlooping?",
            cluster_id="cluster-a",
        )
        assert unrelated_k8s_hits == []

        # Relevant Service Mesh 3 / Istio / Sail queries must still match
        for relevant_query in (
            "How do I check if a namespace is enrolled in Service Mesh 3?",
            "Why is istio sidecar not injecting into my namespace?",
            "ServiceMeshMemberRoll",
        ):
            hits = search_knowledge(db, query=relevant_query, cluster_id="cluster-a")
            assert hits, f"Expected hit for query: {relevant_query}"
            assert {item.document_id for item in hits} == {sm3_doc.id}


def test_separate_embedding_endpoint_url_validation_and_client():
    from podpilot_api.model_provider import (
        ModelProfileConfig,
        OpenAIResponsesProvider,
        validate_embedding_endpoint,
    )

    assert validate_embedding_endpoint("https://embed.example.test/v1", "system") == "system"
    assert validate_embedding_endpoint("https://embed.example.test/v1", "plaintext") == "system"
    assert validate_embedding_endpoint("https://embed.example.test/v1", "custom_ca") == "custom_ca"
    assert validate_embedding_endpoint("http://bge-m3.ai-ops.svc:8080/v1", "system") == "plaintext"
    assert validate_embedding_endpoint("http://bge-m3.ai-ops.svc.cluster.local:8080/v1", "system") == "plaintext"

    with pytest.raises(ValueError):
        validate_embedding_endpoint("http://embed.example.test/v1", "system")
    with pytest.raises(ValueError):
        validate_embedding_endpoint("https://user:pass@embed.example.test/v1", "system")

    profile = ModelProfileConfig(
        provider_label="Test",
        base_url="https://chat.example.test/v1",
        chat_model="chat-model",
        embedding_model="bge-m3",
        embedding_base_url="http://bge-m3.ai-ops.svc:8080/v1",
        timeout_seconds=30.0,
        max_output_tokens=1024,
        tls_mode="system",
    )
    embed_client = OpenAIResponsesProvider._embedding_client(profile, "embed-token")
    assert str(embed_client.base_url).rstrip("/") == "http://bge-m3.ai-ops.svc:8080/v1"
    assert embed_client.api_key == "embed-token"


def test_save_and_probe_model_profile_with_separate_embedding_url(tmp_path: Path):
    import re
    from fastapi.testclient import TestClient

    from podpilot_api.auth import Role, StaticRoleResolver
    from podpilot_api.main import _resolve_embedding_support, create_app
    from podpilot_api.model_provider import CapabilityReport
    from podpilot_api.models import ModelProfile
    from podpilot_api.settings import Settings

    db_path = tmp_path / "embed_url.db"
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

    class MemoryCreds:
        def __init__(self) -> None:
            self.store: dict[str, str] = {}

        def get(self, key: str) -> str | None:
            return self.store.get(key)

        def set(self, token: str, key: str) -> None:
            self.store[key] = token

        def delete(self, key: str) -> None:
            self.store.pop(key, None)

    probe_calls: list[dict[str, object]] = []
    embed_calls: list[dict[str, object]] = []

    class FakeProvider:
        def probe(self, profile, api_key, *, embedding_api_key=None):
            probe_calls.append({
                "base_url": profile.base_url,
                "embedding_base_url": profile.embedding_base_url,
                "api_key": api_key,
                "embedding_api_key": embedding_api_key,
            })
            return CapabilityReport(
                reachable=True,
                tls_valid=True,
                authenticated=True,
                model_available=True,
                streaming=True,
                tool_calls=True,
                structured_output=True,
                ask_schemas=True,
                embeddings=True,
            )

        def embed_texts(self, profile, api_key, texts):
            embed_calls.append({
                "embedding_base_url": profile.embedding_base_url,
                "embedding_model": profile.embedding_model,
                "api_key": api_key,
                "texts": list(texts),
            })
            return [[1.0, 0.0] for _ in texts]

    creds = MemoryCreds()
    fake_provider = FakeProvider()
    app = create_app(
        settings=settings,
        role_resolver=StaticRoleResolver({"ada": Role.BREAKGLASS}),
        model_provider=fake_provider,
        credential_store=creds,
    )
    with TestClient(app, base_url="https://testserver") as client:
        page = client.get("/settings/model", headers={"x-forwarded-user": "ada"})
        assert page.status_code == 200
        assert 'id="embedding-settings-form"' in page.text
        csrf = re.search(r'name="podpilot-csrf" content="([^"]+)"', page.text).group(1)
        headers = {"x-forwarded-user": "ada", "x-podpilot-csrf": csrf}

        # Reject embedding_base_url without embedding_model
        bad_missing_model = client.post(
            "/api/v1/model-profile",
            headers=headers,
            data={
                "provider_label": "Primary",
                "base_url": "https://chat.example.test/v1",
                "chat_model": "gpt-chat",
                "embedding_base_url": "https://embed.example.test/v1",
                "api_token": "chat-secret-token-1234",
                "api_type": "chat-completions",
                "tls_mode": "system",
            },
        )
        assert bad_missing_model.status_code == 422

        # Reject external plaintext http:// embedding URL
        bad_http = client.post(
            "/api/v1/model-profile",
            headers=headers,
            data={
                "provider_label": "Primary",
                "base_url": "https://chat.example.test/v1",
                "chat_model": "gpt-chat",
                "embedding_model": "bge-m3",
                "embedding_base_url": "http://embed.example.test/v1",
                "api_token": "chat-secret-token-1234",
                "api_type": "chat-completions",
                "tls_mode": "system",
            },
        )
        assert bad_http.status_code == 422

        # Save valid separate HTTPS embeddings URL + separate embedding token
        saved = client.post(
            "/api/v1/model-profile",
            headers=headers,
            data={
                "provider_label": "Primary",
                "base_url": "https://chat.example.test/v1",
                "chat_model": "gpt-chat",
                "embedding_model": "bge-m3",
                "embedding_base_url": "https://embed.example.test/v1/",
                "api_token": "chat-secret-token-1234",
                "embedding_api_token": "embed-secret-token-5678",
                "api_type": "chat-completions",
                "tls_mode": "system",
            },
        )
        assert saved.status_code == 200
        profile_id = saved.json()["profile_id"]

        # Model settings page never leaks the token
        refreshed = client.get(f"/settings/model?edit={profile_id}", headers={"x-forwarded-user": "ada"})
        assert refreshed.status_code == 200
        assert "embed-secret-token-5678" not in refreshed.text

        # Probe passes both chat key and separate embedding key
        probed = client.post(f"/api/v1/model-profiles/{profile_id}/probe", headers=headers)
        assert probed.status_code == 200
        assert probe_calls[-1]["embedding_base_url"] == "https://embed.example.test/v1"
        assert probe_calls[-1]["api_key"] == "chat-secret-token-1234"
        assert probe_calls[-1]["embedding_api_key"] == "embed-secret-token-5678"

        # _resolve_embedding_support uses the separate embedding key and URL
        with Session(app.state.engine) as db:
            emb_model, embedder = _resolve_embedding_support(
                db, provider=fake_provider, credentials=creds
            )
            assert emb_model == "bge-m3"
            assert embedder is not None
            embedder(["hello world"])
            assert embed_calls[-1]["embedding_base_url"] == "https://embed.example.test/v1"
            assert embed_calls[-1]["api_key"] == "embed-secret-token-5678"

        # Clearing the separate embedding token falls back to the primary API token
        cleared = client.post(
            "/api/v1/model-profile",
            headers=headers,
            data={
                "profile_id": str(profile_id),
                "provider_label": "Primary",
                "base_url": "https://chat.example.test/v1",
                "chat_model": "gpt-chat",
                "embedding_model": "bge-m3",
                "embedding_base_url": "http://bge-m3.ai-ops.svc:8080/v1",
                "clear_embedding_api_token": "true",
                "api_type": "chat-completions",
                "tls_mode": "system",
            },
        )
        assert cleared.status_code == 200
        probed_after_clear = client.post(f"/api/v1/model-profiles/{profile_id}/probe", headers=headers)
        assert probed_after_clear.status_code == 200
        assert probe_calls[-1]["embedding_base_url"] == "http://bge-m3.ai-ops.svc:8080/v1"
        assert probe_calls[-1]["embedding_api_key"] is None

        with Session(app.state.engine) as db:
            row = db.get(ModelProfile, profile_id)
            assert row is not None
            assert row.embedding_credential_key is None
            emb_model, embedder = _resolve_embedding_support(
                db, provider=fake_provider, credentials=creds
            )
            assert embedder is not None
            embedder(["fallback token test"])
            assert embed_calls[-1]["api_key"] == "chat-secret-token-1234"


def test_migration_0032_embedding_endpoint_url_roundtrip(tmp_path: Path, monkeypatch):
    from podpilot_api.settings import get_settings

    db_path = tmp_path / "alembic_0032.db"
    db_url = f"sqlite:///{db_path}"
    monkeypatch.setenv("PODPILOT_DATABASE_URL", db_url)
    get_settings.cache_clear()
    try:
        cfg = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
        cfg.set_main_option("sqlalchemy.url", db_url)
        command.upgrade(cfg, "0032_embedding_endpoint_url")

        engine = create_engine(db_url)
        cols = {col["name"] for col in inspect(engine).get_columns("model_profiles")}
        assert "embedding_base_url" in cols
        assert "embedding_credential_key" in cols

        command.downgrade(cfg, "0031_knowledge_embeddings")
        cols_after_down = {col["name"] for col in inspect(engine).get_columns("model_profiles")}
        assert "embedding_base_url" not in cols_after_down
        assert "embedding_credential_key" not in cols_after_down

        command.upgrade(cfg, "head")
        cols_after_up = {col["name"] for col in inspect(engine).get_columns("model_profiles")}
        assert "embedding_base_url" in cols_after_up
        assert "embedding_credential_key" in cols_after_up
        engine.dispose()
    finally:
        get_settings.cache_clear()


def test_delete_knowledge_entry_removes_document_chunks_embeddings_and_fts(tmp_path: Path):
    import re
    from fastapi.testclient import TestClient

    from podpilot_api.auth import Role, StaticRoleResolver
    from podpilot_api.main import create_app
    from podpilot_api.models import AuditEvent, KnowledgeChunk, KnowledgeChunkEmbedding, KnowledgeDocument
    from podpilot_api.settings import Settings

    db_path = tmp_path / "delete_memory.db"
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
    app = create_app(
        settings=settings,
        role_resolver=StaticRoleResolver({"ada": Role.BREAKGLASS, "grace": Role.INVESTIGATOR}),
    )
    with TestClient(app, base_url="https://testserver") as client:
        page = client.get("/memory", headers={"x-forwarded-user": "ada"})
        assert page.status_code == 200
        csrf = re.search(r'name="podpilot-csrf" content="([^"]+)"', page.text).group(1)
        admin_headers = {"x-forwarded-user": "ada", "x-podpilot-csrf": csrf}

        created = client.post(
            "/api/v1/knowledge",
            headers=admin_headers,
            data={
                "title": "Obsolete Service Mesh CRD note",
                "content": "Temporary draft note to be deleted.",
                "source_type": "cluster_fact",
            },
        )
        assert created.status_code == 200
        doc_id = created.json()["document_id"]

        # Seed a vector embedding row for this chunk to confirm delete cleans it up too
        with Session(app.state.engine) as db:
            doc = db.get(KnowledgeDocument, doc_id)
            assert doc is not None
            embed_document_chunks(
                db, doc, embedder=lambda texts: [[1.0, 0.0] for _ in texts], embedding_model="embed-v1"
            )
            db.commit()

        # Disable the entry first (common case: deleting disabled entries)
        disabled = client.post(
            f"/api/v1/knowledge/{doc_id}/status",
            headers=admin_headers,
            data={"enabled": "false"},
        )
        assert disabled.status_code == 200

        edit_page = client.get(f"/memory?edit={doc_id}", headers={"x-forwarded-user": "ada"})
        assert edit_page.status_code == 200
        assert f'data-delete-url="/api/v1/knowledge/{doc_id}/delete"' in edit_page.text

        # Non-admin cannot delete
        forbidden = client.post(
            f"/api/v1/knowledge/{doc_id}/delete",
            headers={"x-forwarded-user": "grace", "x-podpilot-csrf": csrf},
        )
        assert forbidden.status_code == 403

        # Admin deletes the disabled entry
        deleted = client.post(f"/api/v1/knowledge/{doc_id}/delete", headers=admin_headers)
        assert deleted.status_code == 200
        assert deleted.json()["status"] == "deleted"
        assert deleted.json()["deleted_versions"] == 1

        # Second delete returns 404
        missing = client.post(f"/api/v1/knowledge/{doc_id}/delete", headers=admin_headers)
        assert missing.status_code == 404

        # Verify DB, chunks, embeddings, FTS5, and audit log
        with Session(app.state.engine) as db:
            assert list(db.scalars(select(KnowledgeDocument))) == []
            assert list(db.scalars(select(KnowledgeChunk))) == []
            assert list(db.scalars(select(KnowledgeChunkEmbedding))) == []
            assert search_knowledge(db, query="Obsolete Service Mesh CRD", cluster_id="system") == []
            audit = db.scalars(
                select(AuditEvent).where(AuditEvent.action == "knowledge.delete")
            ).one()
            assert audit.outcome == "deleted"

        after_page = client.get("/memory", headers={"x-forwarded-user": "ada"})
        assert "Obsolete Service Mesh CRD note" not in after_page.text


def test_global_embedding_profile_save_probe_resolve_and_delete(tmp_path: Path):
    import re
    from fastapi.testclient import TestClient

    from podpilot_api.auth import Role, StaticRoleResolver
    from podpilot_api.main import _resolve_embedding_support, create_app
    from podpilot_api.models import ModelProfile
    from podpilot_api.settings import Settings

    db_path = tmp_path / "global_embed.db"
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

    class MemoryCreds:
        def __init__(self) -> None:
            self.store: dict[str, str] = {}

        def get(self, key: str) -> str | None:
            return self.store.get(key)

        def set(self, token: str, key: str) -> None:
            self.store[key] = token

        def delete(self, key: str) -> None:
            self.store.pop(key, None)

    embed_calls: list[dict[str, object]] = []

    class FakeEmbedProvider:
        def embed_texts(self, profile, api_key, texts):
            embed_calls.append({
                "base_url": profile.base_url,
                "embedding_model": profile.embedding_model,
                "tls_mode": profile.tls_mode,
                "api_key": api_key,
                "texts": list(texts),
            })
            return [[0.6, 0.8, 0.0] for _ in texts]

    creds = MemoryCreds()
    fake_provider = FakeEmbedProvider()
    app = create_app(
        settings=settings,
        role_resolver=StaticRoleResolver({"ada": Role.BREAKGLASS}),
        model_provider=fake_provider,
        credential_store=creds,
    )
    with TestClient(app, base_url="https://testserver") as client:
        # Create two chat models with NO per-model embedding settings
        now = datetime.now(timezone.utc)
        with Session(app.state.engine) as db:
            db.add(ModelProfile(
                id=1, updated_at=now, updated_by="ada",
                provider_label="Primary Chat", api_type="chat-completions",
                base_url="https://chat-1.example.test/v1", chat_model="gpt-oss-120b",
                credential_key="model_1", tls_mode="system",
                timeout_seconds=180.0, max_output_tokens=16000, is_active=True, status="ready",
            ))
            db.add(ModelProfile(
                id=2, updated_at=now, updated_by="ada",
                provider_label="Secondary Chat", api_type="chat-completions",
                base_url="https://chat-2.example.test/v1", chat_model="gemma-4-31b-it",
                credential_key="model_2", tls_mode="system",
                timeout_seconds=180.0, max_output_tokens=16000, is_active=False, status="ready",
            ))
            db.commit()

        page = client.get("/settings/model", headers={"x-forwarded-user": "ada"})
        assert page.status_code == 200
        assert 'id="embedding-settings-form"' in page.text
        assert 'name="embedding_base_url"' not in page.text
        csrf = re.search(r'name="podpilot-csrf" content="([^"]+)"', page.text).group(1)
        headers = {"x-forwarded-user": "ada", "x-podpilot-csrf": csrf}

        # Reject external plaintext http:// URL
        bad = client.post(
            "/api/v1/embedding-profile",
            headers=headers,
            data={
                "base_url": "http://embed.example.test/v1",
                "embedding_model": "embedding-gemma",
                "tls_mode": "plaintext",
            },
        )
        assert bad.status_code == 422

        # Save unauthenticated in-cluster Service endpoint
        saved = client.post(
            "/api/v1/embedding-profile",
            headers=headers,
            data={
                "base_url": "http://embedding-gemma.ai-ops.svc:8080/v1/",
                "embedding_model": "embedding-gemma",
                "tls_mode": "plaintext",
            },
        )
        assert saved.status_code == 200
        assert saved.json()["token_configured"] is False

        # Before probe, _resolve_embedding_support does not activate untested endpoint
        with Session(app.state.engine) as db:
            assert _resolve_embedding_support(db, provider=fake_provider, credentials=creds) == (None, None)

        # Probe verifies endpoint and records dimensions
        probed = client.post("/api/v1/embedding-profile/probe", headers=headers)
        assert probed.status_code == 200
        assert probed.json()["status"] == "ready"
        assert probed.json()["dimensions"] == 3

        # Both chat models automatically resolve the single global embedding-gemma endpoint
        with Session(app.state.engine) as db:
            for profile_id in (1, 2):
                chat_profile = db.get(ModelProfile, profile_id)
                model_name, embedder = _resolve_embedding_support(
                    db, provider=fake_provider, credentials=creds, profile=chat_profile
                )
                assert model_name == "embedding-gemma"
                assert embedder is not None
                embedder(["test query"])
                assert embed_calls[-1]["base_url"] == "http://embedding-gemma.ai-ops.svc:8080/v1"

        # /memory shows embedding-gemma as active
        mem_page = client.get("/memory", headers={"x-forwarded-user": "ada"})
        assert mem_page.status_code == 200
        assert "embedding-gemma" in mem_page.text

        # Update with an optional bearer token
        with_token = client.post(
            "/api/v1/embedding-profile",
            headers=headers,
            data={
                "base_url": "https://embed.example.test/v1",
                "embedding_model": "embedding-gemma",
                "tls_mode": "system",
                "api_token": "embed-bearer-secret-9999",
            },
        )
        assert with_token.status_code == 200
        assert with_token.json()["token_configured"] is True
        assert client.post("/api/v1/embedding-profile/probe", headers=headers).json()["status"] == "ready"
        assert embed_calls[-1]["api_key"] == "embed-bearer-secret-9999"

        # Token is never leaked in Model settings HTML
        settings_after = client.get("/settings/model", headers={"x-forwarded-user": "ada"})
        assert "embed-bearer-secret-9999" not in settings_after.text
        assert "clear_api_token" in settings_after.text

        # Delete returns to lexical-only
        deleted = client.post("/api/v1/embedding-profile/delete", headers=headers)
        assert deleted.status_code == 200
        assert creds.get("embedding_global") is None
        with Session(app.state.engine) as db:
            assert _resolve_embedding_support(db, provider=fake_provider, credentials=creds) == (None, None)


def test_migration_0033_global_embedding_profile_roundtrip(tmp_path: Path, monkeypatch):
    from podpilot_api.settings import get_settings

    db_path = tmp_path / "alembic_0033.db"
    db_url = f"sqlite:///{db_path}"
    monkeypatch.setenv("PODPILOT_DATABASE_URL", db_url)
    get_settings.cache_clear()
    try:
        cfg = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
        cfg.set_main_option("sqlalchemy.url", db_url)
        command.upgrade(cfg, "0033_global_embedding_profile")

        engine = create_engine(db_url)
        assert "embedding_profiles" in inspect(engine).get_table_names()

        command.downgrade(cfg, "0032_embedding_endpoint_url")
        assert "embedding_profiles" not in inspect(engine).get_table_names()

        command.upgrade(cfg, "head")
        assert "embedding_profiles" in inspect(engine).get_table_names()
        engine.dispose()
    finally:
        get_settings.cache_clear()
