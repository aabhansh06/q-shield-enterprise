"""Harden crypto_engine active policy concurrency, tenant FK ownership, and column bounds.

Revision ID: 20261215_0002
Revises: 20261214_0001
Create Date: 2026-12-15 13:52:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "20261215_0002"
down_revision: str | Sequence[str] | None = "20261214_0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.alter_column(
        "crypto_algorithm_catalog",
        "parameter_set",
        existing_type=sa.String(length=128),
        type_=sa.String(length=64),
        existing_nullable=False,
    )
    op.create_check_constraint(
        op.f("ck_crypto_algorithm_catalog_parameter_set_non_empty"),
        "crypto_algorithm_catalog",
        "char_length(btrim(parameter_set)) > 0",
    )
    op.create_check_constraint(
        op.f("ck_crypto_algorithm_catalog_tls_named_group_non_empty"),
        "crypto_algorithm_catalog",
        "tls_named_group_id IS NULL OR char_length(btrim(tls_named_group_id)) > 0",
    )

    op.create_unique_constraint(
        "uq_crypto_assessment_policies_tenant_id_id",
        "crypto_assessment_policies",
        ["tenant_id", "id"],
    )
    op.create_index(
        "uq_crypto_assessment_policies_active_tenant_name",
        "crypto_assessment_policies",
        ["tenant_id", "policy_name"],
        unique=True,
        postgresql_where=sa.text("is_active IS TRUE"),
    )
    op.create_check_constraint(
        op.f("ck_crypto_assessment_policies_tenant_id_non_empty"),
        "crypto_assessment_policies",
        "char_length(btrim(tenant_id)) > 0",
    )
    op.create_check_constraint(
        op.f("ck_crypto_assessment_policies_policy_name_non_empty"),
        "crypto_assessment_policies",
        "char_length(btrim(policy_name)) > 0",
    )
    op.create_check_constraint(
        op.f("ck_crypto_assessment_policies_policy_version_non_empty"),
        "crypto_assessment_policies",
        "char_length(btrim(policy_version)) > 0",
    )

    op.drop_constraint(
        op.f("fk_crypto_assessment_records_policy_id_crypto_assessment_policies"),
        "crypto_assessment_records",
        type_="foreignkey",
    )
    op.create_foreign_key(
        "fk_crypto_assessment_records_tenant_policy",
        "crypto_assessment_records",
        "crypto_assessment_policies",
        ["tenant_id", "policy_id"],
        ["tenant_id", "id"],
        ondelete="RESTRICT",
    )
    op.create_index(
        "ix_crypto_assessment_records_tenant_policy",
        "crypto_assessment_records",
        ["tenant_id", "policy_id"],
        unique=False,
    )
    op.create_check_constraint(
        op.f("ck_crypto_assessment_records_tenant_id_non_empty"),
        "crypto_assessment_records",
        "char_length(btrim(tenant_id)) > 0",
    )
    op.create_check_constraint(
        op.f("ck_crypto_assessment_records_parameter_set_non_empty"),
        "crypto_assessment_records",
        "parameter_set IS NULL OR char_length(btrim(parameter_set)) > 0",
    )
    op.create_check_constraint(
        op.f("ck_crypto_assessment_records_tls_named_group_non_empty"),
        "crypto_assessment_records",
        "tls_named_group_id IS NULL OR char_length(btrim(tls_named_group_id)) > 0",
    )


def downgrade() -> None:
    op.drop_constraint(
        op.f("ck_crypto_assessment_records_tls_named_group_non_empty"),
        "crypto_assessment_records",
        type_="check",
    )
    op.drop_constraint(
        op.f("ck_crypto_assessment_records_parameter_set_non_empty"),
        "crypto_assessment_records",
        type_="check",
    )
    op.drop_constraint(
        op.f("ck_crypto_assessment_records_tenant_id_non_empty"),
        "crypto_assessment_records",
        type_="check",
    )
    op.drop_index(
        "ix_crypto_assessment_records_tenant_policy",
        table_name="crypto_assessment_records",
    )
    op.drop_constraint(
        "fk_crypto_assessment_records_tenant_policy",
        "crypto_assessment_records",
        type_="foreignkey",
    )
    op.create_foreign_key(
        op.f("fk_crypto_assessment_records_policy_id_crypto_assessment_policies"),
        "crypto_assessment_records",
        "crypto_assessment_policies",
        ["policy_id"],
        ["id"],
        ondelete="RESTRICT",
    )

    op.drop_constraint(
        op.f("ck_crypto_assessment_policies_policy_version_non_empty"),
        "crypto_assessment_policies",
        type_="check",
    )
    op.drop_constraint(
        op.f("ck_crypto_assessment_policies_policy_name_non_empty"),
        "crypto_assessment_policies",
        type_="check",
    )
    op.drop_constraint(
        op.f("ck_crypto_assessment_policies_tenant_id_non_empty"),
        "crypto_assessment_policies",
        type_="check",
    )
    op.drop_index(
        "uq_crypto_assessment_policies_active_tenant_name",
        table_name="crypto_assessment_policies",
        postgresql_where=sa.text("is_active IS TRUE"),
    )
    op.drop_constraint(
        "uq_crypto_assessment_policies_tenant_id_id",
        "crypto_assessment_policies",
        type_="unique",
    )

    op.drop_constraint(
        op.f("ck_crypto_algorithm_catalog_tls_named_group_non_empty"),
        "crypto_algorithm_catalog",
        type_="check",
    )
    op.drop_constraint(
        op.f("ck_crypto_algorithm_catalog_parameter_set_non_empty"),
        "crypto_algorithm_catalog",
        type_="check",
    )
    op.alter_column(
        "crypto_algorithm_catalog",
        "parameter_set",
        existing_type=sa.String(length=64),
        type_=sa.String(length=128),
        existing_nullable=False,
    )
