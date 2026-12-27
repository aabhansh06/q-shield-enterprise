"""Cross-module governance enforcement and unified 8-module dashboard tests."""

from __future__ import annotations

import hashlib
import hmac
import os
import sqlite3
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from pydantic import SecretStr
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from app.core.errors import ConflictError, ValidationDomainError
from app.db.base import Base
from app.domain.types import CryptographicMode
from app.modules.administration import (
    AdministrationService,
    ApprovalRequestType,
    CreateApprovalRequest,
    DatabaseTenantGovernancePort,
    EnterpriseSecurityPolicyConfig,
    InviteUserRequest,
    RegisterTenantRequest,
    TenantLifecycleRequest,
    TenantQuotas,
    TenantSecuritySettings,
    TenantStatus,
    UpsertEnterprisePolicyRequest,
)
from app.modules.communications import (
    CommPolicyRequirement,
    CommunicationsService,
    CreateConversationRequest,
    DomainSeparatedKeyEstablishmentProvider,
    EstablishSessionRequest,
)
from app.modules.crypto_engine import CryptoEngineService
from app.modules.discovery import (
    DiscoveryService,
    DiscoveryTargetCreate,
    DiscoveryTargetType,
    DiscoveryTriggerType,
)
from app.modules.migration_engine import (
    CreateMigrationPlanRequest,
    MigrationPlanningService,
    MigrationPlanStatus,
    TransitionMigrationPlanRequest,
)
from app.modules.reporting import CreateExecutiveReportRequest, ReportFormat, ReportingService
from app.modules.risk_engine import HndlRiskAssessmentRequest, HndlRiskService
from app.modules.vault import (
    CreateVaultKeyRequest,
    EnvMasterKeyBackend,
    KeyBackendType,
    LocalFilesystemVaultStorage,
    VaultFileUploadMetadata,
    VaultPolicyRequirement,
    VaultService,
)


class _TestHybridKemBackend:
    """In-test simulated PqcKemBackend strictly for verifying hybrid enforcement paths."""

    @property
    def provider_name(self) -> str:
        return "test.kem"

    @property
    def provider_version(self) -> str:
        return "1.0.0"

    def supports_ml_kem_768(self) -> bool:
        return True

    def generate_keypair_ml_kem_768(self) -> tuple[bytes, bytes]:
        priv = os.urandom(32)
        return hashlib.sha256(b"pub|" + priv).digest(), priv

    def encapsulate_ml_kem_768(self, public_key: bytes) -> tuple[bytes, bytes]:
        eph = os.urandom(32)
        ct = eph + hmac.new(public_key, eph, hashlib.sha256).digest()
        return ct, hashlib.sha256(b"ss|" + ct).digest()

    def decapsulate_ml_kem_768(self, private_key_ref: bytes, ciphertext: bytes) -> bytes:
        pub = hashlib.sha256(b"pub|" + private_key_ref).digest()
        eph, tag = ciphertext[:32], ciphertext[32:]
        if not hmac.compare_digest(tag, hmac.new(pub, eph, hashlib.sha256).digest()):
            raise ValueError("Invalid KEM handle")
        return hashlib.sha256(b"ss|" + ciphertext).digest()


@pytest.fixture
def full_platform_env(
    tmp_path: Path,
) -> Iterator[
    tuple[
        Session,
        AdministrationService,
        DiscoveryService,
        HndlRiskService,
        MigrationPlanningService,
        VaultService,
        CommunicationsService,
        ReportingService,
    ]
]:
    engine = create_engine("sqlite:///:memory:", future=True)

    @event.listens_for(engine, "connect")
    def _configure_sqlite(dbapi_conn: sqlite3.Connection, _conn_record: Any) -> None:
        dbapi_conn.create_function("now", 0, lambda: datetime.now(UTC).isoformat())
        dbapi_conn.create_function("btrim", 1, lambda s: s.strip() if isinstance(s, str) else s)
        dbapi_conn.create_function("char_length", 1, lambda s: len(s) if s is not None else None)
        dbapi_conn.execute("PRAGMA foreign_keys=ON")

    Base.metadata.create_all(engine)
    sf = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)
    db = sf()

    gov = DatabaseTenantGovernancePort()
    crypto_engine = CryptoEngineService()
    admin = AdministrationService(db)
    discovery = DiscoveryService(crypto_engine=crypto_engine, governance_port=gov)
    risk = HndlRiskService(discovery_service=discovery, crypto_engine=crypto_engine)
    migration = MigrationPlanningService(
        discovery_service=discovery,
        risk_service=risk,
        crypto_engine=crypto_engine,
        governance_port=gov,
    )
    kem = _TestHybridKemBackend()
    vault = VaultService(
        kms=EnvMasterKeyBackend(kek_secret=SecretStr("V" * 48), kem_backend=kem),
        storage=LocalFilesystemVaultStorage(root_dir=tmp_path / "vault_blobs"),
        crypto_engine=crypto_engine,
        governance_port=gov,
    )
    comms = CommunicationsService(
        key_provider=DomainSeparatedKeyEstablishmentProvider(
            master_secret=SecretStr("C" * 48), kem_backend=kem
        ),
        crypto_engine=crypto_engine,
        governance_port=gov,
    )
    reporting = ReportingService(
        discovery_service=discovery,
        risk_service=risk,
        migration_service=migration,
    )
    try:
        yield db, admin, discovery, risk, migration, vault, comms, reporting
    finally:
        db.close()
        engine.dispose()


def test_cross_module_policy_quota_lifecycle_and_unified_dashboard(
    full_platform_env: tuple[
        Session,
        AdministrationService,
        DiscoveryService,
        HndlRiskService,
        MigrationPlanningService,
        VaultService,
        CommunicationsService,
        ReportingService,
    ],
) -> None:
    db, admin, discovery, risk, migration, vault, comms, reporting = full_platform_env
    tenant = "tenant-cross"

    admin.register_tenant(
        tenant_id=tenant,
        actor_id="sec-admin",
        request=RegisterTenantRequest(
            display_name="Cross Module Bank",
            quotas=TenantQuotas(
                max_discovery_targets=1,
                max_active_conversations=1,
                max_vault_storage_bytes=4096,
            ),
            security_settings=TenantSecuritySettings(require_dual_control_for_policy_changes=False),
        ),
    )
    admin.invite_user(
        tenant_id=tenant,
        actor_id="sec-admin",
        request=InviteUserRequest(
            subject="alice",
            email="alice@cross.bank",
            display_name="Alice",
            activate_immediately=True,
        ),
    )
    admin.upsert_enterprise_policy(
        tenant_id=tenant,
        actor_id="sec-admin",
        request=UpsertEnterprisePolicyRequest(
            policy_name="enterprise-security-baseline",
            expected_version=0,
            config=EnterpriseSecurityPolicyConfig(
                minimum_protection_mode=CryptographicMode.HYBRID,
                vault_policy_requirement=VaultPolicyRequirement.HYBRID_REQUIRED,
                vault_max_retention_days=60,
                vault_max_file_bytes=2048,
                communications_policy_requirement=CommPolicyRequirement.HYBRID_REQUIRED,
                communications_max_epoch_ttl_seconds=1800,
            ),
            change_summary="Enforce tenant hybrid PQC policy across Vault and Communications",
        ),
    )
    admin.create_approval_request(
        tenant_id=tenant,
        actor_id="sec-admin",
        request=CreateApprovalRequest(
            request_type=ApprovalRequestType.TENANT_SUSPENSION,
            target_resource_type="tenant",
            target_resource_id=tenant,
            proposed_changes={"reason": "Scheduled maintenance check"},
            rationale="Pending DR verification sign-off",
        ),
    )

    target = discovery.register_target(
        tenant_id=tenant,
        target_in=DiscoveryTargetCreate(
            name="core-tls",
            target_type=DiscoveryTargetType.TLS_CONFIG,
            target_identifier="tls://core.cross.bank:443",
            is_authorized=True,
        ),
        actor_id="alice",
        session=db,
    )
    with pytest.raises(ConflictError, match="quota"):
        discovery.register_target(
            tenant_id=tenant,
            target_in=DiscoveryTargetCreate(
                name="extra-tls",
                target_type=DiscoveryTargetType.TLS_CONFIG,
                target_identifier="tls://extra.cross.bank:443",
                is_authorized=True,
            ),
            actor_id="alice",
            session=db,
        )

    disc_res = discovery.discover_offline(
        tenant_id=tenant,
        target_id=target.target_id,
        source_kind=DiscoveryTargetType.TLS_CONFIG,
        payload={
            "server_name": "core.cross.bank",
            "tls_version": "TLSv1.3",
            "cipher_suites": ["TLS_AES_256_GCM_SHA384"],
            "named_groups": ["X25519"],
        },
        source_location="core-tls.json",
        actor_id="alice",
        trigger_type=DiscoveryTriggerType.MANUAL,
        session=db,
    )

    assess = risk.create_assessment(
        tenant_id=tenant,
        request=HndlRiskAssessmentRequest(snapshot_id=disc_res.snapshot.snapshot_id),
        actor_id="alice",
        session=db,
    )
    plan = migration.create_plan(
        tenant_id=tenant,
        request=CreateMigrationPlanRequest(
            plan_name="Core Bank PQC Roadmap",
            snapshot_id=disc_res.snapshot.snapshot_id,
            risk_assessment_id=assess.assessment_id,
        ),
        actor_id="alice",
        session=db,
    )
    assert plan.status == MigrationPlanStatus.DRAFT

    with pytest.raises(ValidationDomainError, match="enterprise security policy"):
        vault.create_key(
            tenant_id=tenant,
            request=CreateVaultKeyRequest(
                key_alias="weak-key",
                backend_type=KeyBackendType.ENV_MASTER_KEY,
                protection_mode=CryptographicMode.CLASSICAL,
            ),
            actor_id="alice",
            session=db,
        )
    vault.create_key(
        tenant_id=tenant,
        request=CreateVaultKeyRequest(
            key_alias="hybrid-kek",
            backend_type=KeyBackendType.ENV_MASTER_KEY,
            protection_mode=CryptographicMode.HYBRID,
            kem_algorithm="X25519MLKEM768",
        ),
        actor_id="alice",
        session=db,
    )
    with pytest.raises(ValidationDomainError, match="retention_days"):
        vault.upload_file(
            tenant_id=tenant,
            metadata=VaultFileUploadMetadata(
                filename="too-long-ret.txt",
                key_alias="hybrid-kek",
                retention_days=120,
            ),
            plaintext_stream=[b"hello"],
            actor_id="alice",
            session=db,
        )
    with pytest.raises(ValidationDomainError, match="maximum"):
        vault.upload_file(
            tenant_id=tenant,
            metadata=VaultFileUploadMetadata(
                filename="oversize.bin",
                key_alias="hybrid-kek",
                retention_days=30,
            ),
            plaintext_stream=[b"X" * 3000],
            actor_id="alice",
            session=db,
        )
    saved_file = vault.upload_file(
        tenant_id=tenant,
        metadata=VaultFileUploadMetadata(
            filename="policy-doc.txt",
            key_alias="hybrid-kek",
            retention_days=30,
        ),
        plaintext_stream=[b"classified-pqc-payload"],
        actor_id="alice",
        session=db,
    )
    assert saved_file.active_version is not None
    assert saved_file.active_version.protection_mode == CryptographicMode.HYBRID

    conv = comms.create_conversation(
        tenant_id=tenant,
        actor_id="alice",
        request=CreateConversationRequest(
            title="PQC SOC Channel",
            policy_requirement=CommPolicyRequirement.CLASSICAL_ALLOWED,
        ),
        session=db,
    )
    assert conv.policy_requirement == CommPolicyRequirement.HYBRID_REQUIRED
    with pytest.raises(ConflictError, match="quota"):
        comms.create_conversation(
            tenant_id=tenant,
            actor_id="alice",
            request=CreateConversationRequest(title="Overflow Thread"),
            session=db,
        )
    with pytest.raises(ValidationDomainError, match="hybrid"):
        comms.establish_session(
            conversation_id=conv.conversation_id,
            tenant_id=tenant,
            actor_id="alice",
            request=EstablishSessionRequest(
                protection_mode=CryptographicMode.CLASSICAL, ttl_seconds=900
            ),
            session=db,
        )
    with pytest.raises(ValidationDomainError, match="enterprise policy maximum"):
        comms.establish_session(
            conversation_id=conv.conversation_id,
            tenant_id=tenant,
            actor_id="alice",
            request=EstablishSessionRequest(
                protection_mode=CryptographicMode.HYBRID,
                key_exchange_algorithm="X25519MLKEM768",
                ttl_seconds=3600,
            ),
            session=db,
        )
    sess = comms.establish_session(
        conversation_id=conv.conversation_id,
        tenant_id=tenant,
        actor_id="alice",
        request=EstablishSessionRequest(
            protection_mode=CryptographicMode.HYBRID,
            key_exchange_algorithm="X25519MLKEM768",
            ttl_seconds=1200,
        ),
        session=db,
    )
    assert sess.protection_mode == CryptographicMode.HYBRID

    dash = reporting.get_dashboard_summary(tenant_id=tenant, session=db)
    assert dash.total_discovered_assets >= 1
    assert dash.vault_summary is not None
    assert dash.vault_summary.active_files == 1
    assert dash.vault_summary.pqc_or_hybrid_files_count == 1
    assert dash.communications_summary is not None
    assert dash.communications_summary.active_sessions == 1
    assert dash.governance_summary is not None
    assert dash.governance_summary.pending_approvals_count == 1
    assert dash.governance_summary.minimum_protection_mode == CryptographicMode.HYBRID
    assert dash.module_availability["vault"].value == "ok"
    assert dash.module_availability["communications"].value == "ok"
    assert dash.module_availability["administration"].value == "ok"

    report = reporting.generate_report(
        tenant_id=tenant,
        request=CreateExecutiveReportRequest(
            title="Unified 8-Module Posture Brief",
            report_format=ReportFormat.HTML,
        ),
        actor_id="alice",
        session=db,
    )
    assert report.summary_metrics["vault_active_files"] == 1
    assert report.summary_metrics["communications_active_sessions"] == 1
    assert report.summary_metrics["pending_governance_approvals"] == 1

    admin.transition_tenant_lifecycle(
        tenant_id=tenant,
        actor_id="sec-admin",
        request=TenantLifecycleRequest(
            target_status=TenantStatus.SUSPENDED, reason="Incident lockdown"
        ),
    )
    with pytest.raises(ConflictError, match="suspended"):
        migration.transition_plan_status(
            tenant_id=tenant,
            plan_id=plan.plan_id,
            request=TransitionMigrationPlanRequest(
                target_status=MigrationPlanStatus.IN_REVIEW,
                reason="Try while suspended",
            ),
            actor_id="alice",
            session=db,
        )
    with pytest.raises(ConflictError, match="suspended"):
        vault.create_key(
            tenant_id=tenant,
            request=CreateVaultKeyRequest(
                key_alias="blocked-key",
                backend_type=KeyBackendType.ENV_MASTER_KEY,
                protection_mode=CryptographicMode.HYBRID,
                kem_algorithm="X25519MLKEM768",
            ),
            actor_id="alice",
            session=db,
        )
    with pytest.raises(ConflictError, match="suspended"):
        discovery.discover_offline(
            tenant_id=tenant,
            target_id=target.target_id,
            source_kind=DiscoveryTargetType.TLS_CONFIG,
            payload={"tls_version": "TLSv1.3", "cipher_suites": ["TLS_AES_256_GCM_SHA384"]},
            source_location="blocked.json",
            actor_id="alice",
            trigger_type=DiscoveryTriggerType.MANUAL,
            session=db,
        )
