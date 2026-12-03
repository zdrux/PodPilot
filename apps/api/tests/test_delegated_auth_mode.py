from __future__ import annotations

import json
import re
from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from podpilot_api.auth import Role, StaticRoleResolver, delegated_session_owner
from podpilot_api.database import build_engine
from podpilot_api.main import (
    DELEGATED_SESSION_COOKIE,
    SYSTEM_CLUSTER_ID,
    DelegatedLoginError,
    create_app,
)
from podpilot_api.models import Base, Cluster
from podpilot_api.settings import Settings


def _csrf(html: str) -> str:
    match = re.search(r'<meta name="podpilot-csrf" content="([^"]+)"', html)
    assert match is not None
    return match.group(1)


def _delegated_app(tmp_path: Path, *, incidents_enabled: bool = True, role_resolver=None):
    ca_file = tmp_path / "ca.crt"
    ca_file.write_text("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n", encoding="utf-8")
    settings = Settings(
        auth_mode="delegated",
        incidents_enabled=incidents_enabled,
        incident_worker_enabled=False,
        incident_connector_discovery_enabled=False,
        data_dir=tmp_path,
        database_url=f"sqlite:///{tmp_path / 'podpilot.db'}",
        service_account_ca_path=ca_file,
        service_ca_path=ca_file,
        adhoc_job_worker_enabled=False,
        cluster_auto_detect_on_connect=False,
    )
    engine = build_engine(settings)
    Base.metadata.create_all(engine)
    engine.dispose()
    resolver = role_resolver or StaticRoleResolver({
        "alice-admin": Role.READ_WRITE,
        "bob-user": Role.INVESTIGATOR,
    })
    return create_app(settings=settings, role_resolver=resolver)


def test_delegated_mode_allows_direct_access_read_only_and_hides_admin_and_incidents(
    tmp_path: Path,
) -> None:
    app = _delegated_app(tmp_path, incidents_enabled=True)
    with TestClient(app, base_url="https://podpilot.example.com") as client:
        # Landing route redirects to Ask -> /delegated/connect without requiring X-Forwarded-User.
        landing = client.get("/", follow_redirects=False)
        assert landing.status_code == 303
        assert landing.headers["location"] == "/ask"
        assert DELEGATED_SESSION_COOKIE in client.cookies

        ask_redirect = client.get("/ask", follow_redirects=False)
        assert ask_redirect.status_code == 303
        assert ask_redirect.headers["location"] == "/delegated/connect"

        connect_page = client.get("/delegated/connect")
        assert connect_page.status_code == 200
        assert 'href="/admin/login"' in connect_page.text
        assert 'href="/incidents"' not in connect_page.text
        assert 'href="/settings/clusters"' not in connect_page.text
        # Raw session cookie must never be leaked into rendered HTML.
        raw_sid = client.cookies[DELEGATED_SESSION_COOKIE]
        assert raw_sid not in connect_page.text

        # Non-admin session cannot access Incidents or Manage endpoints.
        assert client.get("/incidents").status_code == 403
        assert client.get("/incidents/fragment").status_code == 403
        assert client.get("/settings/clusters").status_code == 403
        assert client.get("/settings/model").status_code == 403
        assert client.get("/memory").status_code == 403

        # Starting Ask without a connected cluster redirects to /delegated/connect; Action is forbidden.
        csrf = _csrf(connect_page.text)
        no_cluster = client.post(
            "/api/v1/adhoc-conversations",
            headers={"X-PodPilot-CSRF": csrf},
            data={
                "message": "List failing pods",
                "cluster_ids": json.dumps([SYSTEM_CLUSTER_ID]),
                "execution_mode": "read_only",
            },
            follow_redirects=False,
        )
        assert no_cluster.status_code == 303
        assert no_cluster.headers["location"].startswith("/delegated/connect?")

        action_denied = client.post(
            "/api/v1/adhoc-conversations",
            headers={"X-PodPilot-CSRF": csrf},
            data={
                "message": "Restart deployment",
                "cluster_ids": json.dumps([SYSTEM_CLUSTER_ID]),
                "execution_mode": "action",
            },
            follow_redirects=False,
        )
        assert action_denied.status_code == 403


def test_delegated_mode_admin_login_reuses_group_resolver_and_revokes_temp_token(
    tmp_path: Path, monkeypatch
) -> None:
    revoked_tokens: list[str] = []

    class FakeLoginClient:
        def __init__(self, **_kwargs):
            pass

        def login(self, username: str, password: str):
            if password != "valid-pass":
                raise DelegatedLoginError("Invalid username or password.")
            return SimpleNamespace(
                username=username,
                uid=f"uid-{username}",
                token=f"tok-{username}",
            )

        def revoke(self, token: str):
            revoked_tokens.append(token)
            return True

    monkeypatch.setattr("podpilot_api.main.OpenShiftDelegatedLoginClient", FakeLoginClient)
    app = _delegated_app(tmp_path, incidents_enabled=True)

    with TestClient(app, base_url="https://podpilot.example.com") as client:
        # Connect a remote cluster first as an unauthenticated-front-door session.
        with Session(app.state.engine) as db:
            db.add(Cluster(
                id="dev-a",
                name="DEV A",
                environment="dev",
                api_url="https://api.dev-a.example.com:6443",
                is_enabled=True,
                visibility="shared",
                created_by="alice-admin",
                updated_by="alice-admin",
            ))
            db.commit()

        connect_page = client.get("/delegated/connect")
        csrf = _csrf(connect_page.text)
        connect_resp = client.post(
            "/api/v1/delegated-sessions/connect",
            headers={"X-PodPilot-CSRF": csrf},
            data={
                "cluster_ids": json.dumps(["dev-a"]),
                "username": "dev-operator",
                "password": "valid-pass",
                "consent": "on",
            },
        )
        assert connect_resp.status_code == 200
        sid = client.cookies[DELEGATED_SESSION_COOKIE]
        assert len(app.state.delegated_vault.list_for(
            session_id=sid, owner=delegated_session_owner(sid)
        )) == 1

        # Open Admin Sign In page.
        admin_page = client.get("/admin/login")
        assert admin_page.status_code == 200
        csrf = _csrf(admin_page.text)

        # Wrong password -> 401.
        bad_pw = client.post(
            "/api/v1/admin/login",
            headers={"X-PodPilot-CSRF": csrf},
            data={"username": "alice-admin", "password": "wrong"},
        )
        assert bad_pw.status_code == 401

        # Valid local OpenShift user NOT in admin group -> 403 and temp token revoked.
        not_admin = client.post(
            "/api/v1/admin/login",
            headers={"X-PodPilot-CSRF": csrf},
            data={"username": "bob-user", "password": "valid-pass"},
        )
        assert not_admin.status_code == 403
        assert "tok-bob-user" in revoked_tokens

        # Valid admin user -> 200, temp token revoked, admin & incidents unlocked,
        # and existing cluster connections rebound to the admin owner.
        ok = client.post(
            "/api/v1/admin/login",
            headers={"X-PodPilot-CSRF": csrf},
            data={"username": "alice-admin", "password": "valid-pass"},
        )
        assert ok.status_code == 200
        assert ok.json()["username"] == "alice-admin"
        assert "tok-alice-admin" in revoked_tokens
        assert len(app.state.delegated_vault.list_for(
            session_id=sid, owner="alice-admin"
        )) == 1

        clusters_page = client.get("/settings/clusters")
        assert clusters_page.status_code == 200
        assert 'href="/incidents"' in clusters_page.text
        assert 'data-admin-logout-url="/api/v1/admin/logout"' in clusters_page.text
        assert client.get("/incidents").status_code == 200

        # Admin sign-out drops back to read-only session while keeping cluster connections.
        logout = client.post(
            "/api/v1/admin/logout",
            headers={"X-PodPilot-CSRF": _csrf(clusters_page.text)},
        )
        assert logout.status_code == 200
        assert client.get("/settings/clusters").status_code == 403
        assert client.get("/incidents").status_code == 403
        assert len(app.state.delegated_vault.list_for(
            session_id=sid, owner=delegated_session_owner(sid)
        )) == 1

        # Full session logout revokes cluster tokens and redirects to /delegated/connect (not /oauth/sign_out).
        full_logout = client.get("/session/logout", follow_redirects=False)
        assert full_logout.status_code == 303
        assert full_logout.headers["location"] == "/delegated/connect"
        assert "tok-dev-operator" in revoked_tokens


def test_delegated_admin_survives_role_resolve_error_and_error_page_omits_oauth_sign_out(
    tmp_path: Path, monkeypatch
) -> None:
    class AdminOnlyResolver:
        def can_manage(self, username: str) -> bool:
            return username == "alice-admin"

        def resolve(self, username: str):
            raise RuntimeError("non-admin role groups unavailable")

    class FakeLoginClient:
        def __init__(self, **_kwargs):
            pass

        def login(self, username: str, password: str):
            if password != "valid-pass":
                raise DelegatedLoginError("Invalid username or password.")
            return SimpleNamespace(username=username, uid=f"uid-{username}", token=f"tok-{username}")

        def revoke(self, token: str) -> bool:
            return True

    monkeypatch.setattr("podpilot_api.main.OpenShiftDelegatedLoginClient", FakeLoginClient)
    app = _delegated_app(
        tmp_path,
        role_resolver=AdminOnlyResolver(),
    )
    with TestClient(app, base_url="https://podpilot.example.com") as client:
        # Delegated mode 403 error page links to /admin/login and /ask, not /oauth/sign_out.
        denied = client.get("/settings/clusters")
        assert denied.status_code == 403
        assert "/oauth/sign_out" not in denied.text
        assert 'href="/admin/login"' in denied.text
        assert 'href="/ask"' in denied.text

        # Admin login succeeds and /settings/clusters still loads even when resolve() raises.
        login_page = client.get("/admin/login")
        csrf = _csrf(login_page.text)
        ok = client.post(
            "/api/v1/admin/login",
            headers={"X-PodPilot-CSRF": csrf},
            data={"username": "alice-admin", "password": "valid-pass"},
        )
        assert ok.status_code == 200
        clusters_page = client.get("/settings/clusters")
        assert clusters_page.status_code == 200


def test_delegated_admin_uses_selfsubjectreview_groups_without_cluster_group_rbac(
    tmp_path: Path, monkeypatch
) -> None:
    class BrokenGroupResolver:
        def can_manage(self, username: str) -> bool:
            raise RuntimeError("pod SA lacks groups.user.openshift.io RBAC")

        def resolve(self, username: str):
            raise RuntimeError("pod SA lacks groups.user.openshift.io RBAC")

    class FakeSelfSubjectReviewLoginClient:
        def __init__(self, **_kwargs):
            pass

        def login(self, username: str, password: str):
            groups = ("podpilot-configuration-admins", "system:authenticated") if username == "druciare-adm" else ("system:authenticated",)
            return SimpleNamespace(
                username=username,
                uid=f"uid-{username}",
                token=f"tok-{username}",
                groups=groups,
            )

        def revoke(self, token: str) -> bool:
            return True

    monkeypatch.setattr("podpilot_api.main.OpenShiftDelegatedLoginClient", FakeSelfSubjectReviewLoginClient)
    app = _delegated_app(
        tmp_path,
        role_resolver=BrokenGroupResolver(),
    )
    with TestClient(app, base_url="https://podpilot.example.com") as client:
        login_page = client.get("/admin/login")
        csrf = _csrf(login_page.text)

        # Non-admin whose verified SelfSubjectReview groups do not match -> 403 (not 503).
        denied = client.post(
            "/api/v1/admin/login",
            headers={"X-PodPilot-CSRF": csrf},
            data={"username": "regular-user", "password": "valid-pass"},
        )
        assert denied.status_code == 403

        # Admin whose verified SelfSubjectReview groups match -> 200 and /settings/clusters loads.
        ok = client.post(
            "/api/v1/admin/login",
            headers={"X-PodPilot-CSRF": csrf},
            data={"username": "druciare-adm", "password": "valid-pass"},
        )
        assert ok.status_code == 200
        assert client.get("/settings/clusters").status_code == 200


def test_delegated_cookie_consolidates_chats_across_admin_login_and_logout(
    tmp_path: Path, monkeypatch
) -> None:
    from podpilot_api.models import AdHocConversation

    class FakeLoginClient:
        def __init__(self, **_kwargs):
            pass

        def login(self, username: str, password: str, **_kwargs):
            return SimpleNamespace(
                username=username,
                uid=f"uid-{username}",
                token=f"tok-{username}",
                groups=("podpilot-configuration-admins",),
            )

        def revoke(self, token: str) -> bool:
            return True

    monkeypatch.setattr("podpilot_api.main.OpenShiftDelegatedLoginClient", FakeLoginClient)
    app = _delegated_app(tmp_path)
    with TestClient(app, base_url="https://podpilot.example.com") as client:
        login_page = client.get("/admin/login")
        sid = client.cookies[DELEGATED_SESSION_COOKIE]
        with Session(app.state.engine) as db:
            db.add(AdHocConversation(
                id="conv-before-admin",
                title="Before admin login",
                created_by=delegated_session_owner(sid),
                delegated_session_id=sid,
                cluster_ids_json="[]",
            ))
            db.add(AdHocConversation(
                id="conv-as-admin",
                title="While signed in as admin",
                created_by="alice-admin",
                delegated_session_id=sid,
                cluster_ids_json="[]",
            ))
            db.add(AdHocConversation(
                id="conv-other-browser",
                title="Other browser chat",
                created_by="session:otherbrowser1234",
                delegated_session_id="other-session-cookie-value-000000000000",
                cluster_ids_json="[]",
            ))
            db.commit()

        # Before admin login: both chats sharing this browser cookie are visible, other browser's is not.
        before = client.get("/ask/conv-as-admin")
        assert before.status_code == 200
        assert "Before admin login" in before.text
        assert "While signed in as admin" in before.text
        assert "Other browser chat" not in before.text
        assert client.get("/ask/conv-other-browser").status_code == 404

        # After admin login: still sees both consolidated chats in the same list.
        csrf = _csrf(login_page.text)
        assert client.post(
            "/api/v1/admin/login",
            headers={"X-PodPilot-CSRF": csrf},
            data={"username": "alice-admin", "password": "valid-pass"},
        ).status_code == 200
        after = client.get("/ask/conv-before-admin")
        assert after.status_code == 200
        assert "Before admin login" in after.text
        assert "While signed in as admin" in after.text
        assert "Other browser chat" not in after.text
