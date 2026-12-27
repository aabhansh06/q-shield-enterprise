"""Unit tests for Phase 3.3 normalization, CycloneDX 1.6 CBOM, and DiscoveryService."""

from __future__ import annotations

import socket
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock
from uuid import UUID, uuid4

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.errors import (
    AuthorizationError,
    ConflictError,
    NotFoundError,
    ValidationDomainError,
)
from app.domain.types import (
    CorrelationContext,
    CryptographicMode,
    QuantumReadinessStatus,
    RiskSeverity,
)
from app.modules.discovery import (
    CbomImportAdapter,
    CryptoAssetType,
    CycloneDxCbomBuilder,
    DiscoveryNormalizer,
    DiscoveryPort,
    DiscoveryService,
    DiscoveryTargetCreate,
    DiscoveryTargetType,
    RawObservedAsset,
    validate_cyclonedx_cbom,
)
from app.modules.discovery.models import (
    CbomSnapshotModel,
    CryptoAssetModel,
    DiscoveryJobModel,
    DiscoveryTargetModel,
)

pytestmark = pytest.mark.unit


def _sample_rsa_pem() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(UTC)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "cbom.example.test")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .sign(private_key=key, algorithm=hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def test_normalizer_separates_observed_vs_inferred_and_fails_closed_on_unknown_algorithms() -> None:
    normalizer = DiscoveryNormalizer()
    now = datetime.now(UTC)

    observed_ml_kem = RawObservedAsset(
        asset_type=CryptoAssetType.ALGORITHM,
        source_type="tls_config",
        source_location="gateway/nginx.conf",
        observed_at=now,
        is_inferred=False,
        raw_algorithm_name="X25519MLKEM768",
        usage_context="tls_key_exchange",
    )
    inferred_aes = RawObservedAsset(
        asset_type=CryptoAssetType.ALGORITHM,
        source_type="tls_config",
        source_location="gateway/nginx.conf",
        observed_at=now,
        is_inferred=True,
        inference_basis="tls_config_cipher_suite:TLS_AES_256_GCM_SHA384",
        raw_algorithm_name="AES-256-GCM",
        usage_context="bulk_encryption",
    )
    unknown_alg = RawObservedAsset(
        asset_type=CryptoAssetType.ALGORITHM,
        source_type="tls_config",
        source_location="gateway/custom.conf",
        observed_at=now,
        is_inferred=False,
        raw_algorithm_name="CustomProprietaryCipher99",
        usage_context="bulk_encryption",
    )
    incomplete_alg = RawObservedAsset(
        asset_type=CryptoAssetType.ALGORITHM,
        source_type="tls_config",
        source_location="gateway/incomplete.conf",
        observed_at=now,
        is_inferred=False,
        raw_algorithm_name="ML-KEM",
        usage_context="key_establishment",
    )

    assets = normalizer.normalize_many([observed_ml_kem, inferred_aes, unknown_alg, incomplete_alg])
    assert assets[0].is_inferred is False
    assert assets[0].inference_basis is None
    assert assets[0].cryptographic_mode == CryptographicMode.HYBRID
    assert assets[0].readiness == QuantumReadinessStatus.HYBRID

    assert assets[1].is_inferred is True
    assert assets[1].inference_basis == "tls_config_cipher_suite:TLS_AES_256_GCM_SHA384"
    # Symmetric AES-256-GCM alone never produces QUANTUM_SAFE under PQC-3/CryptoEngine policy.
    assert assets[1].cryptographic_mode == CryptographicMode.CLASSICAL

    assert assets[2].readiness == QuantumReadinessStatus.UNKNOWN
    assert assets[2].cryptographic_mode == CryptographicMode.UNKNOWN
    assert assets[2].severity in {RiskSeverity.MEDIUM, RiskSeverity.HIGH}

    assert assets[3].readiness == QuantumReadinessStatus.UNKNOWN
    assert assets[3].cryptographic_mode == CryptographicMode.UNKNOWN


def test_cyclonedx_cbom_builder_deterministic_validation_and_round_trip() -> None:
    service = DiscoveryService()
    cert_pem = _sample_rsa_pem()
    observed_at = datetime(2026, 12, 15, 12, 0, tzinfo=UTC)

    assets_a, summary_a, cbom_a = service.analyze_offline(
        source_kind=DiscoveryTargetType.X509_ARTIFACT,
        payload=cert_pem,
        source_location="edge/server.crt",
        target_identifier="edge/server.crt",
        observed_at=observed_at,
    )
    assert summary_a["total_assets"] == 2
    assert summary_a["observed_count"] == 2
    assert summary_a["inferred_count"] == 0
    assert cbom_a["bomFormat"] == "CycloneDX"
    assert cbom_a["specVersion"] == "1.6"
    # 2 persisted assets (certificate + public_key) + 2 companion algorithm components
    assert len(cbom_a["components"]) == 4
    assert len(cbom_a["dependencies"]) == 2
    by_ref = {comp["bom-ref"]: comp for comp in cbom_a["components"]}
    cert_comp = next(
        c for c in cbom_a["components"] if c["cryptoProperties"]["assetType"] == "certificate"
    )
    pk_comp = next(
        c
        for c in cbom_a["components"]
        if c["cryptoProperties"]["assetType"] == "related-crypto-material"
    )
    sig_ref = cert_comp["cryptoProperties"]["certificateProperties"]["signatureAlgorithmRef"]
    pk_alg_ref = pk_comp["cryptoProperties"]["relatedCryptoMaterialProperties"]["algorithmRef"]
    assert by_ref[sig_ref]["cryptoProperties"]["assetType"] == "algorithm"
    assert by_ref[pk_alg_ref]["cryptoProperties"]["assetType"] == "algorithm"

    # Deterministic re-build on reversed asset order
    builder = CycloneDxCbomBuilder()
    cbom_reversed = builder.build(
        list(reversed(assets_a)),
        target_identifier="edge/server.crt",
        snapshot_version=1,
        generated_at=observed_at,
    )
    assert cbom_reversed == cbom_a

    # Import -> Re-normalize -> Validate round-trip
    reimported_obs = CbomImportAdapter().discover(cbom_a, source_location="roundtrip.cdx.json")
    reassessed = DiscoveryNormalizer().normalize_many(reimported_obs)
    by_alg = {item.normalized_algorithm: item for item in reassessed}
    assert set(by_alg.keys()) == {"RSA-2048", "RSASSA-PKCS1-v1_5"}
    assert by_alg["RSA-2048"].readiness == QuantumReadinessStatus.QUANTUM_VULNERABLE
    assert by_alg["RSASSA-PKCS1-v1_5"].readiness == QuantumReadinessStatus.UNKNOWN

    # Validation rejects dangling dependency refs & private keys
    broken_dep = {**cbom_a, "dependencies": [{"ref": "missing-ref", "dependsOn": []}]}
    with pytest.raises(ValidationDomainError, match="does not match any component"):
        validate_cyclonedx_cbom(broken_dep)

    pem_leak = "-----BEGIN PRIVATE KEY-----\nMIIBVgIBADANBgkqh\n-----END PRIVATE KEY-----"
    leaked = {
        **cbom_a,
        "metadata": {
            "timestamp": "2026-12-15T12:00:00Z",
            "tools": [],
            "properties": [{"name": "note", "value": pem_leak}],
        },
    }
    with pytest.raises(ValidationDomainError, match="Private key material"):
        validate_cyclonedx_cbom(leaked)


def test_discovery_service_offline_persistence_tenant_isolation_and_rollback() -> None:
    tenant_a = "tenant-alpha"
    tenant_b = "tenant-beta"
    target_id = uuid4()
    now = datetime.now(UTC)

    target_row = DiscoveryTargetModel(
        id=target_id,
        tenant_id=tenant_a,
        name="Gateway TLS Config",
        target_type=DiscoveryTargetType.TLS_CONFIG.value,
        target_identifier="gateway/nginx.conf",
        is_authorized=True,
        allow_private_network=False,
        target_metadata={},
        created_at=now,
        updated_at=now,
    )

    session = MagicMock(spec=Session)
    session.begin_nested.return_value = MagicMock()
    session.scalar.return_value = 0  # snapshot_version -> 1

    # Simulate database-generated ids/timestamps on add/flush
    def fake_add(obj: object) -> None:
        if isinstance(obj, (DiscoveryJobModel, CbomSnapshotModel, CryptoAssetModel)):
            if getattr(obj, "id", None) is None:
                obj.id = uuid4()
            if getattr(obj, "created_at", None) is None:
                obj.created_at = now
            if getattr(obj, "updated_at", None) is None:
                obj.updated_at = now

    session.add.side_effect = fake_add
    session.scalars.return_value.first.return_value = target_row

    service = DiscoveryService(session, tenant_id=tenant_a)
    port: DiscoveryPort = service
    assert port is service

    result = service.discover_offline(
        tenant_id=tenant_a,
        target_id=target_id,
        source_kind=DiscoveryTargetType.TLS_CONFIG,
        payload="ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768;\n",
        source_location="gateway/nginx.conf",
        actor_id="analyst-1",
    )
    assert result.job.tenant_id == tenant_a
    assert result.snapshot.snapshot_version == 1
    assert result.snapshot.asset_count == len(result.snapshot.assets) == 2
    assert result.snapshot.cbom_document["specVersion"] == "1.6"
    session.commit.assert_called_once()

    # Reject live TLS endpoint scanning in offline mode
    with pytest.raises(ValidationDomainError, match="Live TLS endpoint"):
        service.discover_offline(
            tenant_id=tenant_a,
            target_id=target_id,
            source_kind=DiscoveryTargetType.TLS_ENDPOINT,
            payload={},
            source_location="https://external.example.com:443",
        )

    # Cross-tenant isolation: target lookup returns None -> NotFoundError
    session.reset_mock()
    session.scalars.return_value.first.return_value = None
    with pytest.raises(NotFoundError):
        service.discover_offline(
            tenant_id=tenant_b,
            target_id=target_id,
            source_kind=DiscoveryTargetType.TLS_CONFIG,
            payload="ssl_protocols TLSv1.3;",
            source_location="gateway/nginx.conf",
        )
    cross_tenant_service = DiscoveryService(session, tenant_id=tenant_b)
    assert (
        cross_tenant_service.get_snapshot(
            result.snapshot.snapshot_id,
            context=CorrelationContext(
                request_id="req-cross",
                actor_id="analyst-b",
            ),
        )
        is None
    )

    # DB failure during snapshot persistence rolls back transaction cleanly
    session.reset_mock()
    session.scalars.return_value.first.return_value = target_row
    session.scalar.return_value = 0
    session.begin_nested.return_value = MagicMock()

    def fail_on_snapshot_flush() -> None:
        # Second flush belongs to CbomSnapshotRepository.create_snapshot
        if any(isinstance(call.args[0], CbomSnapshotModel) for call in session.add.call_args_list):
            raise IntegrityError("INSERT", {}, Exception("simulated constraint violation"))

    session.flush.side_effect = fail_on_snapshot_flush
    with pytest.raises(ConflictError):
        service.discover_offline(
            tenant_id=tenant_a,
            target_id=target_id,
            source_kind=DiscoveryTargetType.TLS_CONFIG,
            payload="ssl_protocols TLSv1.3;",
            source_location="gateway/nginx.conf",
        )
    session.rollback.assert_called_once()
    session.commit.assert_not_called()

    # register_target rolls back cleanly on duplicate conflict
    session.reset_mock()
    session.flush.side_effect = IntegrityError("INSERT", {}, Exception("unique violation"))
    session.begin_nested.return_value = MagicMock()
    with pytest.raises(ConflictError):
        service.register_target(
            tenant_id=tenant_a,
            target_in=DiscoveryTargetCreate(
                name="Duplicate Target",
                target_type=DiscoveryTargetType.TLS_CONFIG,
                target_identifier="gateway/nginx.conf",
            ),
        )
    session.rollback.assert_called_once()
    assert isinstance(UUID(str(target_id)), UUID)


def _make_fake_paginated_session(
    *,
    tenant_id: str,
    target_row: DiscoveryTargetModel,
    snapshot_row: CbomSnapshotModel,
    asset_rows: list[CryptoAssetModel],
) -> MagicMock:
    """Mock SQLAlchemy Session enforcing tenant_id filtering and LIMIT/OFFSET slicing."""
    session = MagicMock(spec=Session)
    sorted_rows = sorted(
        sorted(asset_rows, key=lambda r: r.id),
        key=lambda r: r.observed_at,
        reverse=True,
    )
    observed_pages: list[tuple[int, int]] = []

    def handle_scalar(stmt: object) -> int:
        compiled = stmt.compile()  # type: ignore[attr-defined]
        params = compiled.params
        req_tenant = next((v for k, v in params.items() if "tenant_id" in k), None)
        if req_tenant != tenant_id:
            return 0
        return len(sorted_rows)

    def handle_scalars(stmt: object) -> MagicMock:
        compiled = stmt.compile()  # type: ignore[attr-defined]
        sql_text = str(compiled)
        params = compiled.params
        result_proxy = MagicMock()
        req_tenant = next((v for k, v in params.items() if "tenant_id" in k), None)
        if req_tenant != tenant_id:
            result_proxy.first.return_value = None
            result_proxy.all.return_value = []
            return result_proxy

        if "FROM cbom_snapshots" in sql_text:
            result_proxy.first.return_value = snapshot_row
        elif "FROM discovery_targets" in sql_text:
            result_proxy.first.return_value = target_row
        elif "FROM crypto_assets" in sql_text:
            assert "ORDER BY crypto_assets.observed_at DESC, crypto_assets.id ASC" in sql_text
            limit_clause = getattr(stmt, "_limit_clause", None)
            offset_clause = getattr(stmt, "_offset_clause", None)
            limit_val = int(limit_clause.value) if limit_clause is not None else 200
            offset_val = int(offset_clause.value) if offset_clause is not None else 0
            observed_pages.append((limit_val, offset_val))
            result_proxy.all.return_value = sorted_rows[offset_val : offset_val + limit_val]
        else:
            result_proxy.first.return_value = None
            result_proxy.all.return_value = []
        return result_proxy

    session.scalar.side_effect = handle_scalar
    session.scalars.side_effect = handle_scalars
    session._observed_pages = observed_pages
    return session


def test_discovery_service_paginates_snapshots_above_200_assets_deterministically() -> None:
    from app.domain.types import PrimitiveRole

    tenant_a = "tenant-enterprise-a"
    tenant_b = "tenant-enterprise-b"
    now = datetime(2026, 12, 15, 14, 0, tzinfo=UTC)
    target_id = uuid4()
    snapshot_id = uuid4()

    target_row = DiscoveryTargetModel(
        id=target_id,
        tenant_id=tenant_a,
        name="Enterprise Gateway",
        target_type=DiscoveryTargetType.TLS_CONFIG.value,
        target_identifier="edge/enterprise.conf",
        is_authorized=True,
        allow_private_network=False,
        target_metadata={},
        created_at=now,
        updated_at=now,
    )

    for total_count in (201, 405):
        asset_rows = [
            CryptoAssetModel(
                id=uuid4(),
                tenant_id=tenant_a,
                snapshot_id=snapshot_id,
                asset_type=CryptoAssetType.ALGORITHM.value,
                source_type="tls_config",
                source_location=f"edge/host-{idx:04d}.conf",
                observed_at=now,  # Identical timestamp tests deterministic id tie-breaker
                is_inferred=False,
                inference_basis=None,
                raw_algorithm_name="X25519MLKEM768",
                normalized_algorithm="X25519MLKEM768",
                primitive_role=PrimitiveRole.HYBRID_KEY_AGREEMENT.value,
                cryptographic_mode=CryptographicMode.HYBRID.value,
                readiness=QuantumReadinessStatus.HYBRID.value,
                severity=RiskSeverity.LOW.value,
                rationale="Hybrid PQ key exchange.",
                evidence_metadata={},
                created_at=now,
                updated_at=now,
            )
            for idx in range(total_count)
        ]
        snapshot_row = CbomSnapshotModel(
            id=snapshot_id,
            tenant_id=tenant_a,
            target_id=target_id,
            job_id=None,
            bom_format="CycloneDX",
            spec_version="1.6",
            serial_number=f"urn:uuid:{uuid4()}",
            snapshot_version=1,
            asset_count=total_count,
            risk_summary={"total_assets": total_count},
            cbom_document={"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []},
            created_at=now,
            updated_at=now,
        )

        session = _make_fake_paginated_session(
            tenant_id=tenant_a,
            target_row=target_row,
            snapshot_row=snapshot_row,
            asset_rows=asset_rows,
        )
        service = DiscoveryService(session, tenant_id=tenant_a)
        ctx = CorrelationContext(request_id="req-page-test", actor_id="analyst-1")

        summary_1 = service.get_snapshot(snapshot_id, context=ctx)
        summary_2 = service.get_snapshot(snapshot_id, context=ctx)
        detail = service.get_snapshot_detail(snapshot_id, tenant_id=tenant_a)

        assert summary_1 is not None and summary_2 is not None and detail is not None
        assert len(summary_1.assets) == total_count
        assert len(detail.assets) == total_count
        assert len({a.asset_id for a in summary_1.assets}) == total_count
        assert len({a.asset_id for a in detail.assets}) == total_count
        # Stable ordering across repeated reads and between get_snapshot and get_snapshot_detail
        assert [a.asset_id for a in summary_1.assets] == [a.asset_id for a in summary_2.assets]
        assert [a.asset_id for a in summary_1.assets] == [a.asset_id for a in detail.assets]

        expected_pages_per_call = [(200, offset) for offset in range(0, total_count, 200)]
        assert session._observed_pages == expected_pages_per_call * 3

        # Cross-tenant isolation across paginated queries
        cross_service = DiscoveryService(session, tenant_id=tenant_b)
        assert cross_service.get_snapshot(snapshot_id, context=ctx) is None
        assert cross_service.get_snapshot_detail(snapshot_id, tenant_id=tenant_b) is None

    # Bounded upper asset cap prevents unbounded memory retrieval
    bounded_session = _make_fake_paginated_session(
        tenant_id=tenant_a,
        target_row=target_row,
        snapshot_row=snapshot_row,
        asset_rows=asset_rows,  # 405 rows from last loop iteration
    )
    capped_service = DiscoveryService(bounded_session, tenant_id=tenant_a, max_snapshot_assets=400)
    with pytest.raises(ValidationDomainError, match="exceeds maximum allowed limit"):
        capped_service.get_snapshot_detail(snapshot_id, tenant_id=tenant_a)


def test_large_cbom_scalability_within_bounds_and_boundary_rejections() -> None:
    import json

    from app.domain.types import PrimitiveRole
    from app.modules.discovery import DiscoveredAssetCreate, compute_risk_summary
    from app.modules.discovery.repository import CbomSnapshotRepository

    observed_at = datetime(2026, 12, 15, 14, 30, tzinfo=UTC)
    large_assets = [
        DiscoveredAssetCreate(
            asset_type=CryptoAssetType.ALGORITHM,
            source_type="tls_config",
            source_location=f"gateway/vhost-{idx:04d}.conf",
            observed_at=observed_at,
            is_inferred=False,
            raw_algorithm_name="X25519MLKEM768",
            normalized_algorithm="X25519MLKEM768",
            algorithm_family="X25519MLKEM768",
            primitive_role=PrimitiveRole.HYBRID_KEY_AGREEMENT,
            cryptographic_mode=CryptographicMode.HYBRID,
            parameter_set="X25519MLKEM768",
            readiness=QuantumReadinessStatus.HYBRID,
            severity=RiskSeverity.LOW,
            rationale="Hybrid PQ key establishment.",
            evidence_metadata={"asset_ref": f"ref-{idx:04d}"},
        )
        for idx in range(1200)
    ]

    # Enterprise 1,200-asset CBOM succeeds end-to-end (previously failed 1,000 items / 20k nodes)
    builder = CycloneDxCbomBuilder()
    large_cbom = builder.build(
        large_assets,
        target_identifier="enterprise-gateway-fleet",
        snapshot_version=1,
        generated_at=observed_at,
    )
    assert len(large_cbom["components"]) == 1200

    reimported = CbomImportAdapter().discover(
        json.dumps(large_cbom),
        source_location="enterprise-1200.cdx.json",
        observed_at=observed_at,
    )
    assert len(reimported) == 1200

    # Repository accepts persisted 1,200-component CBOM document
    mock_session = MagicMock(spec=Session)
    mock_session.begin_nested.return_value = MagicMock()
    snap_repo = CbomSnapshotRepository(mock_session)
    persisted_snap = snap_repo.create_snapshot(
        CbomSnapshotModel(
            tenant_id="tenant-enterprise",
            target_id=uuid4(),
            serial_number=str(large_cbom["serialNumber"]),
            snapshot_version=1,
            asset_count=1200,
            risk_summary=compute_risk_summary(large_assets),
            cbom_document=large_cbom,
        )
    )
    assert persisted_snap.asset_count == 1200

    # Immediate rejection right above configured max_items and max_total_nodes bounds
    tight_builder = CycloneDxCbomBuilder(max_items=10)
    assert len(tight_builder.build(large_assets[:10], target_identifier="ten")["components"]) == 10
    with pytest.raises(ValidationDomainError, match="exceeds maximum allowed"):
        tight_builder.build(large_assets[:11], target_identifier="eleven")

    with pytest.raises(ValidationDomainError, match="exceeds maximum total element count"):
        validate_cyclonedx_cbom(
            builder.build(large_assets[:10], target_identifier="node-bound"),
            max_items=50,
            max_total_nodes=120,
        )

    # Rejection above max_items on CbomImportAdapter
    tight_importer = CbomImportAdapter(max_items=10, max_total_nodes=1000)
    with pytest.raises(ValidationDomainError, match="exceeds maximum item count"):
        tight_importer.discover(
            builder.build(large_assets[:11], target_identifier="import-11"),
            source_location="too-many.cdx.json",
        )

    # Safe error on deeply nested CBOM without echoing raw content
    deep_cbom: dict[str, object] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [],
    }
    cursor: dict[str, object] = {}
    deep_cbom["metadata"] = cursor
    for _ in range(30):
        nxt: dict[str, object] = {"secret_marker": "clean"}
        cursor["nested"] = nxt
        cursor = nxt
    with pytest.raises(ValidationDomainError, match="maximum nesting depth") as depth_exc:
        validate_cyclonedx_cbom(deep_cbom)
    assert "secret_marker" not in depth_exc.value.message


def test_offline_discovery_requires_target_authorization_and_never_uses_network(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _forbid_network(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("Offline discovery must never initiate network calls.")

    monkeypatch.setattr(socket, "create_connection", _forbid_network)
    monkeypatch.setattr(socket, "getaddrinfo", _forbid_network)

    tenant_a = "tenant-auth-a"
    tenant_b = "tenant-auth-b"
    target_id = uuid4()
    now = datetime.now(UTC)

    unauthorized_target = DiscoveryTargetModel(
        id=target_id,
        tenant_id=tenant_a,
        name="Pending Target",
        target_type=DiscoveryTargetType.TLS_CONFIG.value,
        target_identifier="gateway/pending.conf",
        is_authorized=False,
        allow_private_network=False,
        target_metadata={},
        created_at=now,
        updated_at=now,
    )

    session = MagicMock(spec=Session)
    session.scalars.return_value.first.return_value = unauthorized_target
    service = DiscoveryService(session, tenant_id=tenant_a)

    # Unauthorized target is rejected before any payload parsing or DB persistence
    with pytest.raises(AuthorizationError, match="not authorized"):
        service.discover_offline(
            tenant_id=tenant_a,
            target_id=target_id,
            source_kind=DiscoveryTargetType.TLS_CONFIG,
            payload="ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768;\n",
            source_location="gateway/pending.conf",
            actor_id="analyst-1",
        )
    session.add.assert_not_called()
    session.commit.assert_not_called()

    # Cross-tenant caller receives NotFoundError (never leaks target authorization state)
    session.reset_mock()
    session.scalars.return_value.first.return_value = None
    with pytest.raises(NotFoundError):
        service.discover_offline(
            tenant_id=tenant_b,
            target_id=target_id,
            source_kind=DiscoveryTargetType.TLS_CONFIG,
            payload="ssl_protocols TLSv1.3;",
            source_location="gateway/pending.conf",
        )

    # Authorized target succeeds cleanly with zero network access
    authorized_target = DiscoveryTargetModel(
        id=target_id,
        tenant_id=tenant_a,
        name="Authorized Target",
        target_type=DiscoveryTargetType.TLS_CONFIG.value,
        target_identifier="gateway/approved.conf",
        is_authorized=True,
        allow_private_network=False,
        target_metadata={},
        created_at=now,
        updated_at=now,
    )

    def fake_add(obj: object) -> None:
        if isinstance(obj, (DiscoveryJobModel, CbomSnapshotModel, CryptoAssetModel)):
            if getattr(obj, "id", None) is None:
                obj.id = uuid4()
            if getattr(obj, "created_at", None) is None:
                obj.created_at = now
            if getattr(obj, "updated_at", None) is None:
                obj.updated_at = now

    session.reset_mock()
    session.begin_nested.return_value = MagicMock()
    session.scalar.return_value = 0
    session.add.side_effect = fake_add
    session.scalars.return_value.first.return_value = authorized_target

    result = service.discover_offline(
        tenant_id=tenant_a,
        target_id=target_id,
        source_kind=DiscoveryTargetType.TLS_CONFIG,
        payload="ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768;\n",
        source_location="gateway/approved.conf",
        actor_id="analyst-1",
    )
    assert result.snapshot.asset_count == 2
    session.commit.assert_called_once()
