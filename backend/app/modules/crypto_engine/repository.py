"""Data-access repositories for Crypto Engine PostgreSQL persistence."""

from __future__ import annotations

from collections.abc import Sequence
from uuid import UUID

from sqlalchemy import func, select, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.errors import ConflictError
from app.core.sanitization import (
    sanitize_evidence_metadata as sanitize_evidence_metadata,
)
from app.core.sanitization import (
    validate_identifier,
    validate_optional_identifier,
    validate_pagination,
    validate_tenant_id,
)
from app.domain.types import QuantumReadinessStatus
from app.modules.crypto_engine.models import (
    CryptoAlgorithmModel,
    CryptoAssessmentPolicyModel,
    CryptoAssessmentRecordModel,
)
from app.modules.crypto_engine.policy import AssessmentPolicy
from app.modules.crypto_engine.registry import AlgorithmSpec

_ACTIVE_POLICY_INDEX_NAME = "uq_crypto_assessment_policies_active_tenant_name"

# Preserve internal module helper aliases for backwards compatibility inside crypto_engine.
_validate_identifier = validate_identifier
_validate_optional_identifier = validate_optional_identifier
_validate_tenant_id = validate_tenant_id
_validate_pagination = validate_pagination


def _is_postgresql_session(session: Session) -> bool:
    bind = session.get_bind()
    dialect = getattr(bind, "dialect", None)
    return getattr(dialect, "name", None) == "postgresql"


def _translate_policy_integrity_error(
    exc: IntegrityError,
    *,
    tenant_id: str,
    policy_name: str,
    policy_version: str,
) -> ConflictError:
    orig = getattr(exc, "orig", None)
    diag = getattr(orig, "diag", None)
    constraint_name = getattr(diag, "constraint_name", None)
    detail = f"{constraint_name or ''} {orig or ''} {exc}"
    if _ACTIVE_POLICY_INDEX_NAME in detail:
        return ConflictError(
            f"An active policy already exists for '{policy_name}' in tenant '{tenant_id}'."
        )
    return ConflictError(f"Policy '{policy_name}' version '{policy_version}' already exists.")


class CryptoAlgorithmRepository:
    """Repository managing the persisted cryptographic algorithm catalog."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def upsert_catalog(self, specs: Sequence[AlgorithmSpec]) -> list[CryptoAlgorithmModel]:
        """Synchronize declarative AlgorithmSpec entries idempotently."""
        existing_rows = {
            row.parameter_set: row
            for row in self._session.scalars(select(CryptoAlgorithmModel)).all()
        }
        persisted: list[CryptoAlgorithmModel] = []
        for spec in specs:
            parameter_set = _validate_identifier(
                spec.parameter_set,
                field_name="parameter_set",
                max_length=64,
            )
            tls_named_group_id = _validate_optional_identifier(
                spec.tls_named_group_id,
                field_name="tls_named_group_id",
                max_length=32,
            )
            row = existing_rows.get(parameter_set)
            if row is None:
                row = CryptoAlgorithmModel(
                    algorithm_id=spec.algorithm_id,
                    parameter_set=parameter_set,
                    standard_reference=spec.standard_reference,
                    primitive_role=spec.primitive_role.value,
                    cryptographic_mode=spec.cryptographic_mode.value,
                    standardization_status=spec.standardization_status.value,
                    security_purpose=spec.security_purpose,
                    oid=spec.oid,
                    signature_oids=list(spec.signature_oids),
                    curve_name=spec.curve_name,
                    curve_oid=spec.curve_oid,
                    tls_named_group_id=tls_named_group_id,
                    key_size_bits=spec.key_size_bits,
                    aliases=list(spec.aliases),
                )
                self._session.add(row)
                existing_rows[parameter_set] = row
            else:
                row.algorithm_id = spec.algorithm_id
                row.standard_reference = spec.standard_reference
                row.primitive_role = spec.primitive_role.value
                row.cryptographic_mode = spec.cryptographic_mode.value
                row.standardization_status = spec.standardization_status.value
                row.security_purpose = spec.security_purpose
                row.oid = spec.oid
                row.signature_oids = list(spec.signature_oids)
                row.curve_name = spec.curve_name
                row.curve_oid = spec.curve_oid
                row.tls_named_group_id = tls_named_group_id
                row.key_size_bits = spec.key_size_bits
                row.aliases = list(spec.aliases)
            persisted.append(row)
        self._session.flush()
        return persisted

    def get_by_parameter_set(self, parameter_set: str) -> CryptoAlgorithmModel | None:
        """Return a persisted catalog row by canonical parameter_set."""
        stmt = select(CryptoAlgorithmModel).where(
            CryptoAlgorithmModel.parameter_set == parameter_set
        )
        return self._session.scalars(stmt).first()

    def list_all(self) -> list[CryptoAlgorithmModel]:
        """List all persisted catalog entries deterministically."""
        stmt = select(CryptoAlgorithmModel).order_by(
            CryptoAlgorithmModel.algorithm_id.asc(),
            CryptoAlgorithmModel.parameter_set.asc(),
        )
        return list(self._session.scalars(stmt).all())


class AssessmentPolicyRepository:
    """Tenant-scoped repository for versioned assessment policies."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def create_policy_version(
        self,
        *,
        tenant_id: str,
        policy: AssessmentPolicy,
        actor_id: str | None = None,
        activate: bool = True,
    ) -> CryptoAssessmentPolicyModel:
        """Persist a new policy version safely under concurrent activation."""
        scoped_tenant = _validate_tenant_id(tenant_id)
        policy_name = _validate_identifier(
            policy.policy_name,
            field_name="policy_name",
            max_length=128,
        )
        policy_version = _validate_identifier(
            policy.policy_version,
            field_name="policy_version",
            max_length=64,
        )
        cleaned_actor_id = _validate_optional_identifier(
            actor_id,
            field_name="actor_id",
            max_length=128,
        )

        # Serialize concurrent policy-version writes per (tenant_id, policy_name)
        # on PostgreSQL while keeping the partial unique index as hard invariant.
        if _is_postgresql_session(self._session):
            self._session.execute(
                text("SELECT pg_advisory_xact_lock(hashtext(:tenant_id), hashtext(:policy_name))"),
                {"tenant_id": scoped_tenant, "policy_name": policy_name},
            )

        savepoint = self._session.begin_nested()
        try:
            if activate:
                self._session.execute(
                    update(CryptoAssessmentPolicyModel)
                    .where(
                        CryptoAssessmentPolicyModel.tenant_id == scoped_tenant,
                        CryptoAssessmentPolicyModel.policy_name == policy_name,
                        CryptoAssessmentPolicyModel.is_active.is_(True),
                    )
                    .values(is_active=False)
                )

            row = CryptoAssessmentPolicyModel(
                tenant_id=scoped_tenant,
                policy_name=policy_name,
                policy_version=policy_version,
                is_active=activate,
                policy_config=policy.model_dump(mode="json"),
                created_by_actor_id=cleaned_actor_id,
            )
            self._session.add(row)
            self._session.flush()
            savepoint.commit()
        except IntegrityError as exc:
            savepoint.rollback()
            raise _translate_policy_integrity_error(
                exc,
                tenant_id=scoped_tenant,
                policy_name=policy_name,
                policy_version=policy_version,
            ) from exc
        except Exception:
            savepoint.rollback()
            raise
        return row

    def get_by_id(
        self,
        policy_id: UUID,
        *,
        tenant_id: str,
    ) -> CryptoAssessmentPolicyModel | None:
        """Fetch a policy version strictly within the caller's tenant."""
        scoped_tenant = _validate_tenant_id(tenant_id)
        stmt = select(CryptoAssessmentPolicyModel).where(
            CryptoAssessmentPolicyModel.id == policy_id,
            CryptoAssessmentPolicyModel.tenant_id == scoped_tenant,
        )
        return self._session.scalars(stmt).first()

    def get_active_policy(
        self,
        *,
        tenant_id: str,
        policy_name: str,
    ) -> CryptoAssessmentPolicyModel | None:
        """Return the active policy version for a tenant and policy name."""
        scoped_tenant = _validate_tenant_id(tenant_id)
        stmt = (
            select(CryptoAssessmentPolicyModel)
            .where(
                CryptoAssessmentPolicyModel.tenant_id == scoped_tenant,
                CryptoAssessmentPolicyModel.policy_name == policy_name,
                CryptoAssessmentPolicyModel.is_active.is_(True),
            )
            .order_by(CryptoAssessmentPolicyModel.created_at.desc())
        )
        return self._session.scalars(stmt).first()

    def list_policy_versions(
        self,
        tenant_id: str,
        *,
        policy_name: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[CryptoAssessmentPolicyModel]:
        """List paginated policy version history for a tenant (newest first)."""
        scoped_tenant = _validate_tenant_id(tenant_id)
        _validate_pagination(limit=limit, offset=offset)
        cleaned_name = _validate_optional_identifier(
            policy_name,
            field_name="policy_name",
            max_length=128,
        )
        stmt = select(CryptoAssessmentPolicyModel).where(
            CryptoAssessmentPolicyModel.tenant_id == scoped_tenant
        )
        if cleaned_name is not None:
            stmt = stmt.where(CryptoAssessmentPolicyModel.policy_name == cleaned_name)
        stmt = (
            stmt.order_by(CryptoAssessmentPolicyModel.created_at.desc()).limit(limit).offset(offset)
        )
        return list(self._session.scalars(stmt).all())

    def count_policy_versions(
        self,
        tenant_id: str,
        *,
        policy_name: str | None = None,
    ) -> int:
        """Count policy version rows strictly scoped to tenant_id."""
        scoped_tenant = _validate_tenant_id(tenant_id)
        cleaned_name = _validate_optional_identifier(
            policy_name,
            field_name="policy_name",
            max_length=128,
        )
        stmt = (
            select(func.count())
            .select_from(CryptoAssessmentPolicyModel)
            .where(CryptoAssessmentPolicyModel.tenant_id == scoped_tenant)
        )
        if cleaned_name is not None:
            stmt = stmt.where(CryptoAssessmentPolicyModel.policy_name == cleaned_name)
        total = self._session.scalar(stmt)
        return int(total) if total is not None else 0


class CryptoAssessmentRepository:
    """Tenant-isolated repository for cryptographic assessment records."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def create_assessment(
        self,
        record: CryptoAssessmentRecordModel,
    ) -> CryptoAssessmentRecordModel:
        """Validate tenant ownership, field limits, and secret hygiene before persisting."""
        record.tenant_id = _validate_tenant_id(record.tenant_id)
        record.parameter_set = _validate_optional_identifier(
            record.parameter_set,
            field_name="parameter_set",
            max_length=64,
        )
        record.tls_named_group_id = _validate_optional_identifier(
            record.tls_named_group_id,
            field_name="tls_named_group_id",
            max_length=32,
        )
        record.evidence_metadata = sanitize_evidence_metadata(record.evidence_metadata)
        self._session.add(record)
        self._session.flush()
        return record

    def get_by_id(
        self,
        assessment_id: UUID,
        *,
        tenant_id: str,
    ) -> CryptoAssessmentRecordModel | None:
        """Fetch an assessment record strictly scoped to tenant_id."""
        scoped_tenant = _validate_tenant_id(tenant_id)
        stmt = select(CryptoAssessmentRecordModel).where(
            CryptoAssessmentRecordModel.id == assessment_id,
            CryptoAssessmentRecordModel.tenant_id == scoped_tenant,
        )
        return self._session.scalars(stmt).first()

    def list_assessments(
        self,
        *,
        tenant_id: str,
        readiness: QuantumReadinessStatus | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[CryptoAssessmentRecordModel]:
        """List assessment records strictly scoped to tenant_id."""
        scoped_tenant = _validate_tenant_id(tenant_id)
        _validate_pagination(limit=limit, offset=offset)

        stmt = select(CryptoAssessmentRecordModel).where(
            CryptoAssessmentRecordModel.tenant_id == scoped_tenant
        )
        if readiness is not None:
            stmt = stmt.where(CryptoAssessmentRecordModel.readiness == readiness.value)
        stmt = (
            stmt.order_by(CryptoAssessmentRecordModel.created_at.desc()).limit(limit).offset(offset)
        )
        return list(self._session.scalars(stmt).all())

    def count_assessments(
        self,
        *,
        tenant_id: str,
        readiness: QuantumReadinessStatus | None = None,
    ) -> int:
        """Count assessment records strictly scoped to tenant_id."""
        scoped_tenant = _validate_tenant_id(tenant_id)
        stmt = (
            select(func.count())
            .select_from(CryptoAssessmentRecordModel)
            .where(CryptoAssessmentRecordModel.tenant_id == scoped_tenant)
        )
        if readiness is not None:
            stmt = stmt.where(CryptoAssessmentRecordModel.readiness == readiness.value)
        total = self._session.scalar(stmt)
        return int(total) if total is not None else 0
