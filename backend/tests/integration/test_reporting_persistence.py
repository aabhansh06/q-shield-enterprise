"""Live PostgreSQL 16 integration tests for Enterprise Dashboard & Executive Reporting.

Skipped cleanly unless ``QSHIELD_TEST_DATABASE_URL`` points to an isolated PostgreSQL DB.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError

from app.db.base import Base
from app.db.session import create_session_factory
from app.modules.discovery import (
    DiscoveryJobRepository,
    DiscoveryJobStatus,
    DiscoveryTargetRepository,
    DiscoveryTargetType,
    DiscoveryTriggerType,
)
from app.modules.discovery.models import CbomSnapshotModel, DiscoveryJobModel, DiscoveryTargetModel
from app.modules.reporting import (
    CreateExecutiveReportRequest,
    ReportFormat,
    ReportingService,
    ReportType,
)
from app.modules.reporting.models import ExecutiveReportModel

pytestmark = pytest.mark.integration


@pytest.fixture
def pg_engine() -> Iterator[Engine]:
    dsn = os.getenv("QSHIELD_TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("QSHIELD_TEST_DATABASE_URL not set; skipping live PostgreSQL tests.")
    engine = create_engine(dsn, pool_pre_ping=True)
    Base.metadata.create_all(engine)
    try:
        yield engine
    finally:
        with engine.begin() as conn:
            conn.execute(text("DELETE FROM executive_reports"))
            conn.execute(text("DELETE FROM cbom_snapshots"))
            conn.execute(text("DELETE FROM discovery_jobs"))
            conn.execute(text("DELETE FROM discovery_targets"))
        engine.dispose()


def test_postgres_reporting_composite_fk_pdf_persistence_and_cleanup(pg_engine: Engine) -> None:
    session_factory = create_session_factory(pg_engine)
    now = datetime.now(UTC)

    with session_factory() as session:
        t_alpha = DiscoveryTargetRepository(session).create_target(
            DiscoveryTargetModel(
                tenant_id="tenant-alpha",
                name="PG Edge Target",
                target_type=DiscoveryTargetType.TLS_CONFIG.value,
                target_identifier="edge.pg.internal",
                is_authorized=True,
                authorized_by_actor_id="pg-admin",
                authorized_at=now,
                target_metadata={},
            )
        )
        j_alpha = DiscoveryJobRepository(session).create_job(
            DiscoveryJobModel(
                tenant_id="tenant-alpha",
                target_id=t_alpha.id,
                status=DiscoveryJobStatus.COMPLETED.value,
                trigger_type=DiscoveryTriggerType.MANUAL.value,
                request_id=f"pg-rep-job-{uuid4()}",
                summary_counts={"assets": 0},
            )
        )
        snap_alpha = CbomSnapshotModel(
            id=uuid4(),
            tenant_id="tenant-alpha",
            target_id=t_alpha.id,
            job_id=j_alpha.id,
            snapshot_version=1,
            bom_format="CycloneDX",
            spec_version="1.6",
            serial_number=f"urn:uuid:{uuid4()}",
            document_sha256="a" * 64,
            asset_count=0,
            cbom_document={"bomFormat": "CycloneDX", "specVersion": "1.6"},
        )
        session.add(snap_alpha)
        session.commit()

        # Cross-tenant composite FK violation must fail at DB layer
        session.add(
            ExecutiveReportModel(
                id=uuid4(),
                tenant_id="tenant-beta",
                title="Cross-tenant FK Attempt",
                report_type=ReportType.EXECUTIVE_POSTURE.value,
                report_format=ReportFormat.HTML.value,
                status="completed",
                primary_snapshot_id=snap_alpha.id,
                source_snapshot_ids=[],
                source_assessment_ids=[],
                source_plan_ids=[],
                summary_metrics={},
                content_sha256="b" * 64,
                content_size_bytes=4,
                rendered_content=b"html",
                request_id="pg-bad-fk",
            )
        )
        with pytest.raises(IntegrityError):
            session.flush()
        session.rollback()

        svc = ReportingService(session)
        rep = svc.generate_report(
            tenant_id="tenant-alpha",
            request=CreateExecutiveReportRequest(
                title="PG Executive PDF",
                report_type=ReportType.EXECUTIVE_POSTURE,
                report_format=ReportFormat.PDF,
                request_id=f"pg-pdf-{uuid4()}",
            ),
            actor_id="pg-exec",
        )
        dl = svc.download_report(report_id=rep.report_id, tenant_id="tenant-alpha")
        assert dl.content_bytes.startswith(b"%PDF-")

        row = session.get(ExecutiveReportModel, rep.report_id)
        assert row is not None
        row.retention_expires_at = datetime.now(UTC) - timedelta(days=1)
        session.commit()

        cleanup = svc.cleanup_expired_reports(tenant_id="tenant-alpha", actor_id="pg-admin")
        assert cleanup.deleted_count == 1
