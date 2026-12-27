"""Static AST tests enforcing modular monolith boundaries and DB conventions."""

import ast
from pathlib import Path

import pytest

from app.db.base import Base
from app.domain.types import ModuleName
from app.modules.registry import MODULE_BOUNDARIES

pytestmark = pytest.mark.unit

MODULES_ROOT = Path(__file__).resolve().parents[2] / "app" / "modules"


def _iter_imported_modules(file_path: Path) -> list[str]:
    tree = ast.parse(file_path.read_text(encoding="utf-8"), filename=str(file_path))
    imports: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imports.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports.append(node.module)
    return imports


def test_all_domain_modules_registered() -> None:
    assert set(MODULE_BOUNDARIES.keys()) == set(ModuleName)
    for mod in ModuleName:
        assert (MODULES_ROOT / mod.value / "__init__.py").is_file()
        assert (MODULES_ROOT / mod.value / "contracts.py").is_file()


def test_module_dependency_boundaries_via_ast() -> None:
    for mod_name, boundary in MODULE_BOUNDARIES.items():
        mod_dir = MODULES_ROOT / mod_name.value
        for py_file in mod_dir.rglob("*.py"):
            for imported in _iter_imported_modules(py_file):
                if not imported.startswith("app.modules."):
                    continue
                parts = imported.split(".")
                if len(parts) < 3:
                    continue
                target_mod_str = parts[2]
                if target_mod_str == mod_name.value or target_mod_str == "registry":
                    continue
                target_mod = ModuleName(target_mod_str)
                assert target_mod in boundary.allowed_module_dependencies, (
                    f"{py_file} imports disallowed module {target_mod.value}"
                )
                # Cross-module imports may only target package root or .contracts
                assert len(parts) == 3 or (len(parts) == 4 and parts[3] == "contracts"), (
                    f"{py_file} reaches into internal submodule '{imported}' of {target_mod.value}"
                )


def test_sqlalchemy_base_has_deterministic_naming_convention() -> None:
    convention = Base.metadata.naming_convention
    for key in ("ix", "uq", "ck", "fk", "pk"):
        assert key in convention


def test_alembic_ini_contains_no_hardcoded_database_url() -> None:
    alembic_ini = Path(__file__).resolve().parents[2] / "alembic.ini"
    content = alembic_ini.read_text(encoding="utf-8")
    assert "sqlalchemy.url" not in content or "sqlalchemy.url =" not in content
    assert "postgresql://" not in content


def test_architecture_docs_cover_pqc_boundaries_and_threats() -> None:
    docs_root = Path(__file__).resolve().parents[3] / "docs" / "architecture"
    system_arch = (docs_root / "SYSTEM_ARCHITECTURE.md").read_text(encoding="utf-8")
    security_arch = (docs_root / "SECURITY_ARCHITECTURE.md").read_text(encoding="utf-8")

    for required in (
        "ML-KEM (FIPS 203)",
        "ML-DSA (FIPS 204)",
        "SLH-DSA (FIPS 205)",
        "AES-256-GCM",
        "X25519",
        "KDF",
        "TLS Hybrid Key Exchange",
        "PQC Certificates and PKI Migration",
        "Anti-Downgrade",
    ):
        assert required in system_arch

    for required in (
        "Downgrade",
        "Key Isolation",
        "Nonce Misuse",
        "KDF Misuse",
        "TLS Provider Capability",
    ):
        assert required in security_arch
