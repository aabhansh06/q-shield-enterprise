"""Modular monolith boundary declarations and dependency DAG."""

from dataclasses import dataclass

from app.domain.types import ModuleName


@dataclass(frozen=True, slots=True)
class ModuleBoundary:
    """Declarative boundary contract for a bounded context."""

    name: ModuleName
    package: str
    owns: tuple[str, ...]
    allowed_module_dependencies: frozenset[ModuleName]


MODULE_BOUNDARIES: dict[ModuleName, ModuleBoundary] = {
    ModuleName.AUDIT: ModuleBoundary(
        name=ModuleName.AUDIT,
        package="app.modules.audit",
        owns=("audit_events", "evidence_bundles", "compliance_mappings"),
        allowed_module_dependencies=frozenset(),
    ),
    ModuleName.CRYPTO_ENGINE: ModuleBoundary(
        name=ModuleName.CRYPTO_ENGINE,
        package="app.modules.crypto_engine",
        owns=("algorithm_catalog", "pqc_policies", "migration_rules"),
        allowed_module_dependencies=frozenset({ModuleName.AUDIT}),
    ),
    ModuleName.DISCOVERY: ModuleBoundary(
        name=ModuleName.DISCOVERY,
        package="app.modules.discovery",
        owns=("discovery_targets", "discovery_jobs", "cbom_snapshots", "crypto_assets"),
        allowed_module_dependencies=frozenset({ModuleName.CRYPTO_ENGINE, ModuleName.AUDIT}),
    ),
    ModuleName.RISK_ENGINE: ModuleBoundary(
        name=ModuleName.RISK_ENGINE,
        package="app.modules.risk_engine",
        owns=("hndl_risk_policies", "hndl_risk_assessments", "hndl_asset_risk_findings"),
        allowed_module_dependencies=frozenset(
            {
                ModuleName.DISCOVERY,
                ModuleName.CRYPTO_ENGINE,
                ModuleName.AUDIT,
            }
        ),
    ),
    ModuleName.MIGRATION_ENGINE: ModuleBoundary(
        name=ModuleName.MIGRATION_ENGINE,
        package="app.modules.migration_engine",
        owns=(
            "migration_policies",
            "crypto_agility_profiles",
            "migration_plans",
            "migration_plan_versions",
            "migration_decisions",
            "migration_dependencies",
            "migration_blockers",
        ),
        allowed_module_dependencies=frozenset(
            {
                ModuleName.DISCOVERY,
                ModuleName.CRYPTO_ENGINE,
                ModuleName.RISK_ENGINE,
                ModuleName.AUDIT,
            }
        ),
    ),
    ModuleName.REPORTING: ModuleBoundary(
        name=ModuleName.REPORTING,
        package="app.modules.reporting",
        owns=("executive_reports",),
        allowed_module_dependencies=frozenset(
            {
                ModuleName.DISCOVERY,
                ModuleName.CRYPTO_ENGINE,
                ModuleName.RISK_ENGINE,
                ModuleName.MIGRATION_ENGINE,
                ModuleName.VAULT,
                ModuleName.COMMUNICATIONS,
                ModuleName.ADMINISTRATION,
                ModuleName.AUDIT,
            }
        ),
    ),
    ModuleName.VAULT: ModuleBoundary(
        name=ModuleName.VAULT,
        package="app.modules.vault",
        owns=(
            "vault_key_references",
            "vault_key_rotation_events",
            "vault_files",
            "vault_file_versions",
        ),
        allowed_module_dependencies=frozenset({ModuleName.CRYPTO_ENGINE, ModuleName.AUDIT}),
    ),
    ModuleName.COMMUNICATIONS: ModuleBoundary(
        name=ModuleName.COMMUNICATIONS,
        package="app.modules.communications",
        owns=(
            "communication_conversations",
            "communication_participants",
            "communication_sessions",
            "communication_messages",
            "communication_key_events",
        ),
        allowed_module_dependencies=frozenset(
            {ModuleName.CRYPTO_ENGINE, ModuleName.VAULT, ModuleName.AUDIT}
        ),
    ),
    ModuleName.ADMINISTRATION: ModuleBoundary(
        name=ModuleName.ADMINISTRATION,
        package="app.modules.administration",
        owns=(
            "admin_tenants",
            "admin_users",
            "admin_roles",
            "admin_user_roles",
            "admin_enterprise_policies",
            "admin_approval_requests",
            "admin_activity_events",
        ),
        allowed_module_dependencies=frozenset(
            {
                ModuleName.CRYPTO_ENGINE,
                ModuleName.RISK_ENGINE,
                ModuleName.MIGRATION_ENGINE,
                ModuleName.VAULT,
                ModuleName.COMMUNICATIONS,
                ModuleName.AUDIT,
            }
        ),
    ),
    ModuleName.TLS_LAB: ModuleBoundary(
        name=ModuleName.TLS_LAB,
        package="app.modules.tls_lab",
        owns=("lab_targets", "tls_experiments", "handshake_telemetry"),
        allowed_module_dependencies=frozenset({ModuleName.CRYPTO_ENGINE, ModuleName.AUDIT}),
    ),
    ModuleName.VALIDATION: ModuleBoundary(
        name=ModuleName.VALIDATION,
        package="app.modules.validation",
        owns=("validation_suites", "validation_findings", "remediation_plans"),
        allowed_module_dependencies=frozenset(
            {
                ModuleName.DISCOVERY,
                ModuleName.CRYPTO_ENGINE,
                ModuleName.RISK_ENGINE,
                ModuleName.MIGRATION_ENGINE,
                ModuleName.TLS_LAB,
                ModuleName.AUDIT,
            }
        ),
    ),
}
