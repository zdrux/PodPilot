import hashlib
import re
import secrets
from dataclasses import dataclass
from enum import IntEnum
from typing import Protocol

from fastapi import HTTPException, Request, status
from starlette.concurrency import run_in_threadpool

from podpilot_api.delegated_sessions import AdminSessionStore
from podpilot_api.settings import Settings

# OpenShift virtual users and service-account identities commonly contain colons
# (for example, kube:admin and system:serviceaccount:namespace:name). Keep the
# header bounded and reject whitespace/control characters without treating valid
# OpenShift identity syntax as an authentication failure.
USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@:-]{0,252}$")
DELEGATED_SESSION_COOKIE_NAME = "podpilot_delegated_session"


def delegated_session_owner(session_id: str) -> str:
    """Derive a stable, non-reversible owner identifier from a browser session ID."""
    digest = hashlib.sha256(session_id.encode("utf-8")).hexdigest()[:16]
    return f"session:{digest}"


class Role(IntEnum):
    VIEWER = 10
    DELEGATED_OPERATOR = 15
    INVESTIGATOR = 20
    READ_WRITE = 30
    BREAKGLASS = 40

    @property
    def label(self) -> str:
        return self.name.replace("_", " ").title()


@dataclass(frozen=True)
class AuthContext:
    username: str
    role: Role
    can_manage_configuration: bool = False


class RoleResolver(Protocol):
    def resolve(self, username: str) -> Role | None: ...


class StaticRoleResolver:
    def __init__(self, assignments: dict[str, Role]) -> None:
        self._assignments = assignments

    def resolve(self, username: str) -> Role | None:
        return self._assignments.get(username)

    def can_manage(self, username: str) -> bool:
        return self._assignments.get(username) in {Role.READ_WRITE, Role.BREAKGLASS}


def auth_dependency(
    settings: Settings,
    resolver: RoleResolver,
    admin_sessions: AdminSessionStore | None = None,
):
    async def current_user(request: Request) -> AuthContext:
        if settings.auth_mode == "delegated":
            raw_sid = request.cookies.get(DELEGATED_SESSION_COOKIE_NAME, "").strip()
            session_id = raw_sid if 32 <= len(raw_sid) <= 128 else ""
            if not session_id:
                session_id = secrets.token_urlsafe(32)
                request.state.issued_delegated_session_id = session_id
            request.state.delegated_session_id = session_id
            admin_session = (
                admin_sessions.get(session_id=session_id)
                if admin_sessions is not None
                else None
            )
            if admin_session is not None:
                try:
                    capability_resolver = getattr(resolver, "can_manage", None)
                    can_manage = (
                        bool(await run_in_threadpool(capability_resolver, admin_session.username))
                        if callable(capability_resolver)
                        else False
                    )
                    resolved_role = await run_in_threadpool(resolver.resolve, admin_session.username)
                except Exception as exc:
                    raise HTTPException(
                        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                        detail="OpenShift role resolution is temporarily unavailable.",
                    ) from exc
                if can_manage:
                    effective_role = (
                        resolved_role
                        if resolved_role is not None and resolved_role >= Role.INVESTIGATOR
                        else Role.INVESTIGATOR
                    )
                    ctx = AuthContext(
                        username=admin_session.username,
                        role=effective_role,
                        can_manage_configuration=True,
                    )
                    request.state.auth_user = ctx
                    return ctx
                if admin_sessions is not None:
                    admin_sessions.pop(session_id=session_id)
            ctx = AuthContext(
                username=delegated_session_owner(session_id),
                role=Role.DELEGATED_OPERATOR,
                can_manage_configuration=False,
            )
            request.state.auth_user = ctx
            return ctx

        username = request.headers.get(settings.proxy_user_header, "").strip()
        if not username or not USERNAME_PATTERN.fullmatch(username):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="A valid identity from the OpenShift OAuth proxy is required.",
            )

        try:
            role = await run_in_threadpool(resolver.resolve, username)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="OpenShift role resolution is temporarily unavailable.",
            ) from exc

        if role is None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="This OpenShift user has no PodPilot application role.",
            )
        can_manage = False
        capability_resolver = getattr(resolver, "can_manage", None)
        if callable(capability_resolver):
            try:
                can_manage = bool(await run_in_threadpool(capability_resolver, username))
            except Exception as exc:
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="OpenShift capability resolution is temporarily unavailable.",
                ) from exc
        ctx = AuthContext(
            username=username,
            role=role,
            can_manage_configuration=can_manage,
        )
        request.state.auth_user = ctx
        return ctx

    return current_user
