from podpilot_api.auth import Role
from podpilot_openshift.roles import OpenShiftGroupRoleResolver


class FakeGroupReader:
    def __init__(self, memberships: dict[str, set[str]]) -> None:
        self.memberships = memberships
        self.calls = 0

    def users(self, group_name: str) -> set[str]:
        self.calls += 1
        return self.memberships.get(group_name, set())


def test_resolver_selects_highest_role_and_caches() -> None:
    reader = FakeGroupReader(
        {
            "podpilot-investigators": {"grace"},
            "podpilot-read-write": {"grace"},
        }
    )
    resolver = OpenShiftGroupRoleResolver(reader, cache_seconds=60)

    assert resolver.resolve("grace") is Role.READ_WRITE
    first_call_count = reader.calls
    assert resolver.resolve("grace") is Role.READ_WRITE
    assert reader.calls == first_call_count


def test_resolver_returns_viewer_for_authenticated_unassigned_user() -> None:
    resolver = OpenShiftGroupRoleResolver(FakeGroupReader({}), cache_seconds=0)
    assert resolver.resolve("outsider") is Role.VIEWER


def test_resolver_can_explicitly_classify_unassigned_user_as_delegated() -> None:
    resolver = OpenShiftGroupRoleResolver(
        FakeGroupReader({}), cache_seconds=0, default_role=Role.DELEGATED_OPERATOR
    )
    assert resolver.resolve("outsider") is Role.DELEGATED_OPERATOR


def test_empty_role_mappings_can_default_authenticated_user_to_investigator() -> None:
    reader = FakeGroupReader({})
    resolver = OpenShiftGroupRoleResolver(
        reader,
        cache_seconds=0,
        role_groups=((Role.READ_WRITE, ()), (Role.INVESTIGATOR, ())),
        default_role=Role.INVESTIGATOR,
    )

    assert resolver.resolve("authenticated-user") is Role.INVESTIGATOR
    assert reader.calls == 0


def test_resolver_needs_no_group_reads_when_all_elevated_mappings_are_empty() -> None:
    reader = FakeGroupReader({})
    resolver = OpenShiftGroupRoleResolver(
        reader,
        cache_seconds=0,
        role_groups=(),
    )

    assert resolver.resolve("authenticated-user") is Role.VIEWER
    assert reader.calls == 0


def test_resolver_can_still_fail_closed_when_no_default_role_is_requested() -> None:
    resolver = OpenShiftGroupRoleResolver(
        FakeGroupReader({}),
        cache_seconds=0,
        default_role=None,
    )
    assert resolver.resolve("outsider") is None


def test_resolver_supports_multiple_existing_groups_per_role() -> None:
    reader = FakeGroupReader({"corp-sre-secondary": {"lin"}})
    resolver = OpenShiftGroupRoleResolver(
        reader,
        cache_seconds=0,
        role_groups=(
            (Role.READ_WRITE, ("corp-platform-admins",)),
            (Role.INVESTIGATOR, ("corp-sre-primary", "corp-sre-secondary")),
        ),
    )

    assert resolver.resolve("lin") is Role.INVESTIGATOR


def test_resolver_uses_configured_precedence_and_skips_empty_roles() -> None:
    reader = FakeGroupReader({
        "corp-platform-admins": {"sam"},
    })
    resolver = OpenShiftGroupRoleResolver(
        reader,
        cache_seconds=0,
        role_groups=(
            (Role.BREAKGLASS, ()),
            (Role.READ_WRITE, ("corp-platform-admins",)),
            (Role.INVESTIGATOR, ()),
        ),
    )

    assert resolver.resolve("sam") is Role.READ_WRITE


def test_dynamic_group_reader_treats_missing_group_as_empty_and_keeps_errors() -> None:
    import pytest
    from kubernetes.client.exceptions import ApiException
    from podpilot_openshift.roles import DynamicGroupReader

    class FakeGroupResource:
        def get(self, *, name: str):
            if name == "missing-group":
                raise ApiException(status=404, reason="Not Found")
            if name == "forbidden-group":
                raise ApiException(status=403, reason="Forbidden")
            return type("Group", (), {"users": ["dructare-adm"]})()

    class FakeDynamicClient:
        class resources:
            @staticmethod
            def get(*, api_version: str, kind: str):
                assert api_version == "user.openshift.io/v1"
                assert kind == "Group"
                return FakeGroupResource()

    reader = DynamicGroupReader(FakeDynamicClient())  # type: ignore[arg-type]
    assert reader.users("missing-group") == set()
    assert reader.users("existing-group") == {"dructare-adm"}
    with pytest.raises(ApiException):
        reader.users("forbidden-group")


def test_lazy_resolver_can_manage_does_not_query_unrelated_role_groups(monkeypatch) -> None:
    from podpilot_openshift.roles import LazyOpenShiftGroupRoleResolver

    queried: list[str] = []

    class TrackingReader:
        def users(self, group_name: str) -> set[str]:
            queried.append(group_name)
            return {"dructare-adm"} if group_name == "corp-admins" else set()

    monkeypatch.setattr(
        OpenShiftGroupRoleResolver,
        "from_environment",
        classmethod(
            lambda cls, **kwargs: cls(TrackingReader(), **kwargs)
        ),
    )
    lazy = LazyOpenShiftGroupRoleResolver(
        role_groups=((Role.BREAKGLASS, ("podpilot-breakglass",)),),
        management_groups=("corp-admins",),
    )
    assert lazy.can_manage("dructare-adm") is True
    assert queried == ["corp-admins"]
