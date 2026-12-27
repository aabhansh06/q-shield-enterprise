"""Unit & SQLite persistence tests for Phase 9 Enterprise Administration & Governance."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from alembic.config import Config
from alembic.script import ScriptDirectory
from pydantic import ValidationError
from sqlalchemy import create_engine, event, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from app.core.auth import AuthenticatedPrincipal
from app.core.errors import (
    AuthorizationError,
    ConflictError,
    NotFoundError,
    ValidationDomainError,
)
from app.db.base import Base
from app.domain.types import CorrelationContext, CryptographicMode, ModuleName
from app.modules.administration import (
    CANONICAL_PLATFORM_PERMISSIONS,
    AdministrationService,
    ApprovalRequestType,
    ApprovalStatus,
    AssignRoleRequest,
    CreateApprovalRequest,
    CreateRoleRequest,
    DatabaseTokenRevocationChecker,
    DecideApprovalRequest,
    EnterpriseSecurityPolicyConfig,
    InviteUserRequest,
    RegisterTenantRequest,
    TenantLifecycleRequest,
    TenantQuotas,
    TenantSecuritySettings,
    TenantStatus,
    UpdateTenantConfigRequest,
    UpsertEnterprisePolicyRequest,
    UserLifecycleRequest,
    UserStatus,
)
from app.modules.administration.models import (
    AdminActivityEventModel,
    AdminApprovalRequestModel,
    AdminUserModel,
)
from app.modules.audit.contracts import AuditEventInput, AuditEventRecord
from app.modules.communications.contracts import CommPolicyRequirement
from app.modules.vault.contracts import VaultPolicyRequirement

_ADMIN_TABLES = (
    "admin_tenants",
    "admin_users",
    "admin_roles",
    "admin_user_roles",
    "admin_approval_requests",
    "admin_enterprise_policies",
    "admin_activity_events",
)


class _RecordingAudit:
    def __init__(self) -> None:
        self.events: list[AuditEventInput] = []

    def record_event(
        self, event_in: AuditEventInput, *, context: CorrelationContext
    ) -> AuditEventRecord:
        self.events.append(event_in)
        return AuditEventRecord(
            event_id=uuid4(),
            recorded_at=datetime.now(UTC),
            source_module=event_in.source_module,
            action=event_in.action,
            outcome=event_in.outcome,
            integrity_hash_sha256="0" * 64,
        )


def _sqlite_now() -> str:
    return datetime.now(UTC).isoformat()


@pytest.fixture
def admin_env() -> Iterator[
    tuple[Session, sessionmaker[Session], AdministrationService, _RecordingAudit]
]:
    engine = create_engine("sqlite:///:memory:", future=True)

    @event.listens_for(engine, "connect")
    def _configure_sqlite(dbapi_conn: sqlite3.Connection, _conn_record: Any) -> None:
        dbapi_conn.create_function("now", 0, _sqlite_now)
        dbapi_conn.create_function("btrim", 1, lambda s: s.strip() if isinstance(s, str) else s)
        dbapi_conn.create_function("char_length", 1, lambda s: len(s) if s is not None else None)
        dbapi_conn.execute("PRAGMA foreign_keys=ON")

    Base.metadata.create_all(engine, tables=[Base.metadata.tables[t] for t in _ADMIN_TABLES])
    sf = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)
    session = sf()
    audit = _RecordingAudit()
    svc = AdministrationService(session, audit_port=audit)
    try:
        yield session, sf, svc, audit
    finally:
        session.close()
        engine.dispose()


def _register_tenant(
    svc: AdministrationService,
    *,
    tenant_id: str = "tenant-a",
    dual_control: bool = False,
    allowed_domains: list[str] | None = None,
    max_users: int = 50,
) -> None:
    svc.register_tenant(
        tenant_id=tenant_id,
        actor_id="bootstrap-admin",
        request=RegisterTenantRequest(
            display_name=f"Org {tenant_id}",
            organization_domain="acme.example",
            quotas=TenantQuotas(max_users=max_users),
            security_settings=TenantSecuritySettings(
                require_dual_control_for_policy_changes=dual_control,
                allowed_idp_domains=allowed_domains or [],
            ),
        ),
    )


def test_alembic_migration_20261217_0012_head_and_chain() -> None:
    backend_dir = Path(__file__).resolve().parents[2]
    cfg = Config(str(backend_dir / "alembic.ini"))
    cfg.set_main_option("script_location", str(backend_dir / "migrations"))
    script = ScriptDirectory.from_config(cfg)
    heads = script.get_heads()
    assert len(heads) == 1
    rev12 = script.get_revision("20261217_0012")
    assert rev12 is not None
    assert rev12.down_revision == "20261217_0011"


def test_user_model_has_no_password_or_secret_columns() -> None:
    cols = set(AdminUserModel.__table__.columns.keys())
    forbidden = {"password", "password_hash", "secret", "api_key", "mfa_secret", "token"}
    assert cols.isdisjoint(forbidden)


def test_tenant_lifecycle_quotas_domain_policy_and_archival(
    admin_env: tuple[Session, sessionmaker[Session], AdministrationService, _RecordingAudit],
) -> None:
    _, sf, svc, audit = admin_env
    _register_tenant(svc, tenant_id="tenant-q", max_users=1, allowed_domains=["corp.example"])
    # Idempotency retry via request_id
    r1 = svc.register_tenant(
        tenant_id="tenant-idemp",
        actor_id="alice",
        request=RegisterTenantRequest(display_name="Idemp Org", request_id="req-t-1"),
    )
    r2 = svc.register_tenant(
        tenant_id="tenant-idemp",
        actor_id="alice",
        request=RegisterTenantRequest(display_name="Idemp Org", request_id="req-t-1"),
    )
    assert r1.record_id == r2.record_id

    # Domain restriction enforced
    with pytest.raises(ValidationDomainError, match="allowed_idp_domains"):
        svc.invite_user(
            tenant_id="tenant-q",
            actor_id="admin1",
            request=InviteUserRequest(
                subject="ext-1", email="user@gmail.com", display_name="External"
            ),
        )

    # First user fits max_users=1; second user blocked by quota
    u1 = svc.invite_user(
        tenant_id="tenant-q",
        actor_id="admin1",
        request=InviteUserRequest(
            subject="alice-sub",
            email="alice@corp.example",
            display_name="Alice",
            activate_immediately=True,
        ),
    )
    assert u1.status == UserStatus.ACTIVE
    with pytest.raises(ConflictError, match="quota"):
        svc.invite_user(
            tenant_id="tenant-q",
            actor_id="admin1",
            request=InviteUserRequest(
                subject="bob-sub", email="bob@corp.example", display_name="Bob"
            ),
        )

    # Suspend tenant -> checker revokes tokens; activate restores; archive becomes terminal
    checker = DatabaseTokenRevocationChecker(sf)
    principal = AuthenticatedPrincipal(
        subject="alice-sub",
        tenant_id="tenant-q",
        roles=frozenset(),
        permissions=frozenset(),
        issuer="https://idp.example/",
        audience=("q-shield-api",),
        expires_at=datetime.now(UTC) + timedelta(minutes=10),
        issued_at=datetime.now(UTC),
    )
    assert checker.is_principal_revoked(principal) is False

    svc.transition_tenant_lifecycle(
        tenant_id="tenant-q",
        actor_id="admin1",
        request=TenantLifecycleRequest(
            target_status=TenantStatus.SUSPENDED, reason="Incident response"
        ),
    )
    assert checker.is_principal_revoked(principal) is True
    with pytest.raises(ConflictError, match="suspended"):
        svc.update_tenant_config(
            tenant_id="tenant-q",
            actor_id="admin1",
            request=UpdateTenantConfigRequest(display_name="Ok"),
        ) if False else svc.invite_user(
            tenant_id="tenant-q",
            actor_id="admin1",
            request=InviteUserRequest(
                subject="charlie", email="c@corp.example", display_name="Charlie"
            ),
        )

    svc.transition_tenant_lifecycle(
        tenant_id="tenant-q",
        actor_id="admin1",
        request=TenantLifecycleRequest(
            target_status=TenantStatus.ACTIVE, reason="Cleared incident"
        ),
    )
    assert checker.is_principal_revoked(principal) is False

    svc.transition_tenant_lifecycle(
        tenant_id="tenant-q",
        actor_id="admin1",
        request=TenantLifecycleRequest(
            target_status=TenantStatus.ARCHIVED, reason="Offboarded organization"
        ),
    )
    with pytest.raises(ConflictError, match="Archived"):
        svc.transition_tenant_lifecycle(
            tenant_id="tenant-q",
            actor_id="admin1",
            request=TenantLifecycleRequest(target_status=TenantStatus.ACTIVE, reason="Reopen"),
        )
    assert any(e.source_module == ModuleName.ADMINISTRATION for e in audit.events)


def test_rbac_privilege_escalation_inheritance_last_admin_and_session_revocation(
    admin_env: tuple[Session, sessionmaker[Session], AdministrationService, _RecordingAudit],
) -> None:
    session, sf, svc, _ = admin_env
    _register_tenant(svc, tenant_id="tenant-rbac")
    full_perms = frozenset(CANONICAL_PLATFORM_PERMISSIONS)
    viewer_perms = frozenset({"reporting:dashboard:read", "admin:role:write"})

    # Viewer cannot create a role holding permissions they do not possess
    with pytest.raises(AuthorizationError, match="Privilege escalation denied"):
        svc.create_role(
            tenant_id="tenant-rbac",
            actor_id="viewer-1",
            request=CreateRoleRequest(
                role_name="super-rogue",
                description="Attempt escalation",
                permissions=["vault:key:write"],
            ),
            caller_permissions=viewer_perms,
        )

    base_role = svc.create_role(
        tenant_id="tenant-rbac",
        actor_id="root-admin",
        request=CreateRoleRequest(
            role_name="auditor-base",
            description="Read-only base",
            permissions=["reporting:dashboard:read", "admin:activity:read"],
        ),
        caller_permissions=full_perms,
    )
    child_role = svc.create_role(
        tenant_id="tenant-rbac",
        actor_id="root-admin",
        request=CreateRoleRequest(
            role_name="pqc-lead",
            description="Inherits auditor base",
            permissions=["crypto:assess:read"],
            inherits_from_role_id=base_role.role_id,
        ),
        caller_permissions=full_perms,
    )
    assert set(child_role.effective_permissions) == {
        "reporting:dashboard:read",
        "admin:activity:read",
        "crypto:assess:read",
    }

    admin_role = svc.create_role(
        tenant_id="tenant-rbac",
        actor_id="root-admin",
        request=CreateRoleRequest(
            role_name="tenant-admin",
            description="Full tenant administrator",
            permissions=list(full_perms),
            is_admin_role=True,
        ),
        caller_permissions=full_perms,
    )

    # DB triggers / CheckConstraint / cycle check on cyclic role inheritance
    with pytest.raises(IntegrityError):
        session.execute(
            text("UPDATE admin_roles SET inherits_from_role_id = id WHERE id = :rid"),
            {"rid": base_role.role_id.hex},
        )
        session.flush()
    session.rollback()

    a1 = svc.invite_user(
        tenant_id="tenant-rbac",
        actor_id="root-admin",
        request=InviteUserRequest(
            subject="admin-one",
            email="a1@acme.example",
            display_name="Admin One",
            activate_immediately=True,
        ),
    )
    a2 = svc.invite_user(
        tenant_id="tenant-rbac",
        actor_id="root-admin",
        request=InviteUserRequest(
            subject="admin-two",
            email="a2@acme.example",
            display_name="Admin Two",
            activate_immediately=True,
        ),
    )

    # Self-role assignment blocked
    with pytest.raises(AuthorizationError, match="Self-privilege escalation"):
        svc.assign_role_to_user(
            tenant_id="tenant-rbac",
            actor_id="admin-one",
            user_id=a1.user_id,
            request=AssignRoleRequest(role_id=admin_role.role_id, justification="Self grant"),
            caller_permissions=full_perms,
        )

    svc.assign_role_to_user(
        tenant_id="tenant-rbac",
        actor_id="root-admin",
        user_id=a1.user_id,
        request=AssignRoleRequest(role_id=admin_role.role_id, justification="Initial admin"),
        caller_permissions=full_perms,
    )

    # Last active admin cannot be suspended, deactivated, or stripped of admin role
    with pytest.raises(ConflictError, match="last active tenant administrator"):
        svc.transition_user_lifecycle(
            tenant_id="tenant-rbac",
            actor_id="root-admin",
            user_id=a1.user_id,
            request=UserLifecycleRequest(
                target_status=UserStatus.SUSPENDED, reason="Try lock out all admins"
            ),
        )
    with pytest.raises(ConflictError, match="last active administrator"):
        svc.revoke_user_role(
            tenant_id="tenant-rbac",
            actor_id="root-admin",
            user_id=a1.user_id,
            role_id=admin_role.role_id,
            reason="Try strip sole admin",
        )

    # Onboard second active admin -> now suspending/revoking first admin succeeds
    svc.assign_role_to_user(
        tenant_id="tenant-rbac",
        actor_id="root-admin",
        user_id=a2.user_id,
        request=AssignRoleRequest(role_id=admin_role.role_id, justification="Second admin"),
        caller_permissions=full_perms,
    )
    suspended_a1 = svc.transition_user_lifecycle(
        tenant_id="tenant-rbac",
        actor_id="admin-two",
        user_id=a1.user_id,
        request=UserLifecycleRequest(
            target_status=UserStatus.SUSPENDED, reason="Offboarded safely"
        ),
    )
    assert suspended_a1.status == UserStatus.SUSPENDED
    assert suspended_a1.tokens_revoked_before is not None

    # Token issued before revocation is rejected by DatabaseTokenRevocationChecker
    checker = DatabaseTokenRevocationChecker(sf)
    issued_old = datetime.now(UTC) - timedelta(minutes=5)
    old_p = AuthenticatedPrincipal(
        subject="admin-two",
        tenant_id="tenant-rbac",
        roles=frozenset(),
        permissions=frozenset(),
        issuer="https://idp.example/",
        audience=("q-shield-api",),
        expires_at=datetime.now(UTC) + timedelta(minutes=10),
        issued_at=issued_old,
    )
    assert checker.is_principal_revoked(old_p) is False
    svc.revoke_user_sessions(
        tenant_id="tenant-rbac",
        actor_id="root-admin",
        user_id=a2.user_id,
        reason="Key rotation sweep",
    )
    assert checker.is_principal_revoked(old_p) is True
    fresh_p = old_p.model_copy(update={"issued_at": datetime.now(UTC) + timedelta(seconds=5)})
    assert checker.is_principal_revoked(fresh_p) is False


def test_enterprise_policy_safeguards_optimistic_locking_and_dual_control_approvals(
    admin_env: tuple[Session, sessionmaker[Session], AdministrationService, _RecordingAudit],
) -> None:
    session, _, svc, _ = admin_env

    # Anti-override checks reject weakened cross-module policy settings
    with pytest.raises(ValidationError, match="anti-downgrade"):
        EnterpriseSecurityPolicyConfig(migration_block_silent_downgrade=False)
    with pytest.raises(ValidationError, match="POST_QUANTUM"):
        EnterpriseSecurityPolicyConfig(
            minimum_protection_mode=CryptographicMode.POST_QUANTUM,
            vault_policy_requirement=VaultPolicyRequirement.CLASSICAL_ALLOWED,
            communications_policy_requirement=CommPolicyRequirement.PQC_REQUIRED,
        )

    _register_tenant(svc, tenant_id="tenant-pol", dual_control=True)
    v1 = svc.upsert_enterprise_policy(
        tenant_id="tenant-pol",
        actor_id="sec-admin-1",
        request=UpsertEnterprisePolicyRequest(
            policy_name="enterprise-security-baseline",
            expected_version=0,
            config=EnterpriseSecurityPolicyConfig(
                minimum_protection_mode=CryptographicMode.HYBRID,
                vault_policy_requirement=VaultPolicyRequirement.HYBRID_REQUIRED,
                communications_policy_requirement=CommPolicyRequirement.HYBRID_REQUIRED,
            ),
            change_summary="Initial hybrid baseline",
        ),
    )
    assert v1.version_number == 1
    assert v1.is_active is True

    # Direct modification rejected when tenant dual-control is active
    with pytest.raises(ConflictError, match="dual-control approval"):
        svc.upsert_enterprise_policy(
            tenant_id="tenant-pol",
            actor_id="sec-admin-1",
            request=UpsertEnterprisePolicyRequest(
                policy_name="enterprise-security-baseline",
                expected_version=1,
                config=EnterpriseSecurityPolicyConfig(
                    minimum_protection_mode=CryptographicMode.POST_QUANTUM,
                    vault_policy_requirement=VaultPolicyRequirement.PQC_REQUIRED,
                    communications_policy_requirement=CommPolicyRequirement.PQC_REQUIRED,
                ),
                change_summary="Direct bypass attempt",
            ),
        )

    # Stale expected_policy_version rejected before queueing approval
    with pytest.raises(ConflictError, match="Stale expected_policy_version"):
        svc.create_approval_request(
            tenant_id="tenant-pol",
            actor_id="sec-admin-1",
            request=CreateApprovalRequest(
                request_type=ApprovalRequestType.POLICY_UPDATE,
                target_resource_type="enterprise_policy",
                target_resource_id="enterprise-security-baseline",
                expected_policy_version=99,
                proposed_changes={
                    "config": EnterpriseSecurityPolicyConfig(
                        minimum_protection_mode=CryptographicMode.POST_QUANTUM,
                        vault_policy_requirement=VaultPolicyRequirement.PQC_REQUIRED,
                        communications_policy_requirement=CommPolicyRequirement.PQC_REQUIRED,
                    ).model_dump(mode="json")
                },
                rationale="Upgrade to PQC",
            ),
        )

    req = svc.create_approval_request(
        tenant_id="tenant-pol",
        actor_id="sec-admin-1",
        request=CreateApprovalRequest(
            request_type=ApprovalRequestType.POLICY_UPDATE,
            target_resource_type="enterprise_policy",
            target_resource_id="enterprise-security-baseline",
            expected_policy_version=1,
            proposed_changes={
                "change_summary": "Mandate strict PQC across vault & comms",
                "config": EnterpriseSecurityPolicyConfig(
                    minimum_protection_mode=CryptographicMode.POST_QUANTUM,
                    vault_policy_requirement=VaultPolicyRequirement.PQC_REQUIRED,
                    communications_policy_requirement=CommPolicyRequirement.PQC_REQUIRED,
                ).model_dump(mode="json"),
            },
            rationale="CNSA/NIST PQC transition gate",
        ),
    )

    # Self-approval rejected at service layer
    with pytest.raises(AuthorizationError, match="Separation of duties"):
        svc.decide_approval_request(
            tenant_id="tenant-pol",
            actor_id="sec-admin-1",
            approval_id=req.approval_id,
            request=DecideApprovalRequest(
                decision=ApprovalStatus.APPROVED,
                decision_rationale="Trying to approve my own change",
            ),
        )

    # Verify DB-level CHECK constraint ALSO blocks requester == approver
    with pytest.raises(IntegrityError):
        session.add(
            AdminApprovalRequestModel(
                tenant_id="tenant-pol",
                request_type="policy_update",
                target_resource_type="enterprise_policy",
                target_resource_id="enterprise-security-baseline",
                expected_policy_version=1,
                proposed_changes={},
                rationale="DB SoD check",
                status="approved",
                requester_actor_id="same-actor",
                approver_actor_id="same-actor",
                request_id=f"db-sod-{uuid4().hex[:8]}",
            )
        )
        session.flush()
    session.rollback()

    # Second approver approves -> activates v2 & records SHA-256 digest
    decided = svc.decide_approval_request(
        tenant_id="tenant-pol",
        actor_id="sec-approver-2",
        approval_id=req.approval_id,
        request=DecideApprovalRequest(
            decision=ApprovalStatus.APPROVED,
            decision_rationale="Reviewed PQC readiness telemetry across modules",
        ),
    )
    assert decided.status == ApprovalStatus.APPROVED
    assert decided.decision_digest_sha256 is not None
    assert decided.executed_at is not None

    active = svc.get_active_enterprise_policy(tenant_id="tenant-pol")
    assert active is not None
    assert active.version_number == 2
    assert active.approved_by_actor_id == "sec-approver-2"
    assert active.config.minimum_protection_mode == CryptographicMode.POST_QUANTUM

    # Verify tamper-evident activity hash chain links cleanly
    rows = (
        session.query(AdminActivityEventModel)
        .filter(AdminActivityEventModel.tenant_id == "tenant-pol")
        .order_by(AdminActivityEventModel.sequence_number.asc())
        .all()
    )
    assert len(rows) >= 4
    expected_prev = "0" * 64
    for row in rows:
        assert row.previous_event_hash_sha256 == expected_prev
        recomputed = hashlib.sha256(
            json.dumps(
                {
                    "tenant_id": row.tenant_id,
                    "sequence_number": row.sequence_number,
                    "action": row.action,
                    "resource_type": row.resource_type,
                    "resource_id": row.resource_id,
                    "outcome": row.outcome,
                    "actor_id": row.actor_id,
                    "request_id": row.request_id,
                    "details": row.details,
                    "previous_event_hash_sha256": row.previous_event_hash_sha256,
                },
                sort_keys=True,
                separators=(",", ":"),
                default=str,
            ).encode("utf-8")
        ).hexdigest()
        assert row.event_hash_sha256 == recomputed
        expected_prev = row.event_hash_sha256

    # Tenant isolation: Tenant B cannot inspect Tenant A's approvals or policies
    _register_tenant(svc, tenant_id="tenant-b", dual_control=False)
    assert svc.get_active_enterprise_policy(tenant_id="tenant-b") is None
    with pytest.raises(NotFoundError):
        svc.decide_approval_request(
            tenant_id="tenant-b",
            actor_id="b-approver",
            approval_id=req.approval_id,
            request=DecideApprovalRequest(
                decision=ApprovalStatus.APPROVED, decision_rationale="Cross-tenant attack"
            ),
        )
