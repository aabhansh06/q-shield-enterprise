"""Offline dependency manifest scanner for cryptographic libraries."""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from datetime import UTC, datetime

from app.core.errors import ValidationDomainError
from app.core.sanitization import ensure_no_secret_patterns, parse_strict_json, validate_identifier
from app.modules.discovery.adapters.base import (
    DEFAULT_MAX_MANIFEST_BYTES,
    RawObservedAsset,
    check_raw_payload_size,
    ensure_no_private_key_material,
)
from app.modules.discovery.contracts import CryptoAssetType


@dataclass(frozen=True, slots=True)
class CryptoPackageSpec:
    """Declarative metadata for a recognized cryptographic dependency package."""

    ecosystem: str
    canonical_name: str
    capability_note: str


_CRYPTO_PACKAGES: dict[tuple[str, str], CryptoPackageSpec] = {
    # Python (PyPI)
    ("pypi", "cryptography"): CryptoPackageSpec(
        "pypi", "cryptography", "Python CA/PyCA cryptographic primitives and X.509 library"
    ),
    ("pypi", "pyjwt"): CryptoPackageSpec("pypi", "pyjwt", "Python JOSE/JWT signing & verification"),
    ("pypi", "pyopenssl"): CryptoPackageSpec("pypi", "pyopenssl", "Python OpenSSL wrapper"),
    ("pypi", "pycryptodome"): CryptoPackageSpec(
        "pypi", "pycryptodome", "Python symmetric/asymmetric cryptographic library"
    ),
    ("pypi", "pycryptodomex"): CryptoPackageSpec(
        "pypi", "pycryptodomex", "Python standalone cryptographic library"
    ),
    ("pypi", "pynacl"): CryptoPackageSpec("pypi", "pynacl", "Python libsodium binding"),
    ("pypi", "liboqs-python"): CryptoPackageSpec(
        "pypi", "liboqs-python", "Open Quantum Safe liboqs Python bindings (PQC candidate library)"
    ),
    ("pypi", "pqcrypto"): CryptoPackageSpec("pypi", "pqcrypto", "Python PQC library bindings"),
    ("pypi", "bcrypt"): CryptoPackageSpec("pypi", "bcrypt", "Password hashing library"),
    ("pypi", "argon2-cffi"): CryptoPackageSpec("pypi", "argon2-cffi", "Argon2 KDF library"),
    # JavaScript / TypeScript (npm)
    ("npm", "jsonwebtoken"): CryptoPackageSpec("npm", "jsonwebtoken", "Node.js JWT library"),
    ("npm", "jose"): CryptoPackageSpec("npm", "jose", "JavaScript JOSE/JWK/JWT library"),
    ("npm", "node-forge"): CryptoPackageSpec("npm", "node-forge", "JS TLS and PKI library"),
    ("npm", "crypto-js"): CryptoPackageSpec("npm", "crypto-js", "JS symmetric/hash primitives"),
    ("npm", "@noble/curves"): CryptoPackageSpec(
        "npm", "@noble/curves", "JS elliptic-curve signatures & ECDH"
    ),
    ("npm", "@noble/ciphers"): CryptoPackageSpec(
        "npm", "@noble/ciphers", "JS symmetric AEAD ciphers"
    ),
    ("npm", "@noble/hashes"): CryptoPackageSpec("npm", "@noble/hashes", "JS cryptographic hashes"),
    ("npm", "@noble/post-quantum"): CryptoPackageSpec(
        "npm", "@noble/post-quantum", "JS post-quantum ML-KEM / ML-DSA / SLH-DSA library"
    ),
    # Go modules
    ("golang", "golang.org/x/crypto"): CryptoPackageSpec(
        "golang", "golang.org/x/crypto", "Go supplementary cryptography packages"
    ),
    ("golang", "github.com/cloudflare/circl"): CryptoPackageSpec(
        "golang", "github.com/cloudflare/circl", "Cloudflare Interoperable Reusable Crypto Library"
    ),
    # Rust crates
    ("cargo", "rustls"): CryptoPackageSpec("cargo", "rustls", "Rust TLS library"),
    ("cargo", "ring"): CryptoPackageSpec("cargo", "ring", "Rust BoringSSL-derived crypto library"),
    ("cargo", "openssl"): CryptoPackageSpec("cargo", "openssl", "Rust OpenSSL bindings"),
    ("cargo", "aws-lc-rs"): CryptoPackageSpec("cargo", "aws-lc-rs", "Rust AWS-LC crypto library"),
    ("cargo", "ml-kem"): CryptoPackageSpec("cargo", "ml-kem", "Rust ML-KEM crate"),
    ("cargo", "ml-dsa"): CryptoPackageSpec("cargo", "ml-dsa", "Rust ML-DSA crate"),
}

_PEP508_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*(?:\[[^\]]+\])?)\s*(.*)$")
_REQ_SPLIT_RE = re.compile(r"[=<>!~;@]")
_GOMOD_REQUIRE_RE = re.compile(r"^\s*([^\s]+)\s+(v[^\s]+)")


def _norm_pypi(name: str) -> str:
    base = name.split("[", 1)[0].strip().lower()
    return re.sub(r"[-_.]+", "-", base)


class DependencyManifestAdapter:
    """Offline parser for pyproject.toml, requirements.txt, package*.json, go.mod, Cargo.toml."""

    def __init__(self, *, max_input_bytes: int = DEFAULT_MAX_MANIFEST_BYTES) -> None:
        if max_input_bytes < 1:
            raise ValidationDomainError("max_input_bytes must be >= 1.")
        self._max_input_bytes = max_input_bytes

    def discover(
        self,
        payload: str,
        *,
        source_location: str,
        manifest_type: str | None = None,
        observed_at: datetime | None = None,
    ) -> list[RawObservedAsset]:
        """Extract recognized cryptographic dependencies as inferred library assets."""
        clean_location = validate_identifier(
            source_location, field_name="source_location", max_length=512
        )
        if not isinstance(payload, str) or not payload.strip():
            raise ValidationDomainError(f"Empty dependency manifest in '{clean_location}'.")
        check_raw_payload_size(
            payload, max_bytes=self._max_input_bytes, source_label=clean_location
        )
        ensure_no_private_key_material(payload, source_label=clean_location)
        ensure_no_secret_patterns(payload, field_label="dependency_manifest")

        timestamp = observed_at if observed_at is not None else datetime.now(UTC)
        kind = (manifest_type or _infer_manifest_kind(clean_location)).lower()

        if kind == "pyproject.toml":
            deps = self._parse_pyproject(payload, source_location=clean_location)
            ecosystem = "pypi"
        elif kind == "requirements.txt":
            deps = self._parse_requirements(payload)
            ecosystem = "pypi"
        elif kind == "package.json":
            deps = self._parse_package_json(payload, source_location=clean_location)
            ecosystem = "npm"
        elif kind == "package-lock.json":
            deps = self._parse_package_lock(payload, source_location=clean_location)
            ecosystem = "npm"
        elif kind == "go.mod":
            deps = self._parse_gomod(payload, source_location=clean_location)
            ecosystem = "golang"
        elif kind == "cargo.toml":
            deps = self._parse_cargo(payload, source_location=clean_location)
            ecosystem = "cargo"
        else:
            raise ValidationDomainError(f"Unsupported dependency manifest type '{kind}'.")

        observations: list[RawObservedAsset] = []
        seen: set[tuple[str, str | None]] = set()
        for raw_name, raw_version in deps:
            ensure_no_secret_patterns(raw_name, field_label="package_name")
            if raw_version is not None:
                ensure_no_secret_patterns(raw_version, field_label="package_version")
            is_direct_url = raw_version is not None and "://" in raw_version
            version = None if is_direct_url else raw_version

            norm_key = _norm_pypi(raw_name) if ecosystem == "pypi" else raw_name.strip().lower()
            spec = _CRYPTO_PACKAGES.get((ecosystem, norm_key))
            if spec is None:
                continue
            dedupe_key = (spec.canonical_name, version)
            if dedupe_key in seen:
                continue
            seen.add(dedupe_key)
            evidence_meta: dict[str, object] = {
                "manifest_type": kind,
                "capability_note": spec.capability_note,
                "inferred_runtime_usage": False,
            }
            if is_direct_url:
                evidence_meta["version_reference_type"] = "direct_url"
            observations.append(
                RawObservedAsset(
                    asset_type=CryptoAssetType.LIBRARY,
                    source_type=f"manifest:{kind}",
                    source_location=source_location,
                    observed_at=timestamp,
                    is_inferred=True,
                    inference_basis="package_manifest",
                    raw_algorithm_name=spec.canonical_name[:128],
                    usage_context="dependency_inventory",
                    package_name=spec.canonical_name[:256],
                    package_version=version[:64] if version else None,
                    package_ecosystem=spec.ecosystem,
                    evidence_metadata=dict(evidence_meta),
                )
            )
        return observations

    def _parse_pyproject(self, text: str, *, source_location: str) -> list[tuple[str, str | None]]:
        try:
            data = tomllib.loads(text)
        except (tomllib.TOMLDecodeError, RecursionError) as exc:
            raise ValidationDomainError(
                f"Malformed pyproject.toml in '{source_location}'."
            ) from exc
        if not isinstance(data, dict):
            raise ValidationDomainError(f"Invalid pyproject.toml structure in '{source_location}'.")
        raw_specs: list[str] = []
        project = data.get("project")
        if isinstance(project, dict):
            deps = project.get("dependencies")
            if isinstance(deps, list):
                raw_specs.extend(d for d in deps if isinstance(d, str))
            opt = project.get("optional-dependencies")
            if isinstance(opt, dict):
                for group_deps in opt.values():
                    if isinstance(group_deps, list):
                        raw_specs.extend(d for d in group_deps if isinstance(d, str))
        return [_split_pep508(spec) for spec in raw_specs if spec.strip()]

    def _parse_requirements(self, text: str) -> list[tuple[str, str | None]]:
        results: list[tuple[str, str | None]] = []
        for raw_line in text.splitlines():
            line = raw_line.split("#", 1)[0].strip()
            if not line or line.startswith("-"):
                continue
            results.append(_split_pep508(line))
        return results

    def _parse_package_json(
        self, text: str, *, source_location: str
    ) -> list[tuple[str, str | None]]:
        data = parse_strict_json(
            text,
            error_message=f"Malformed package.json in '{source_location}'.",
        )
        if not isinstance(data, dict):
            raise ValidationDomainError(f"Invalid package.json object in '{source_location}'.")
        results: list[tuple[str, str | None]] = []
        for section in (
            "dependencies",
            "devDependencies",
            "optionalDependencies",
            "peerDependencies",
        ):
            block = data.get(section)
            if isinstance(block, dict):
                for pkg, ver in block.items():
                    if isinstance(pkg, str) and pkg.strip():
                        results.append((pkg.strip(), ver.strip() if isinstance(ver, str) else None))
        return results

    def _parse_package_lock(
        self, text: str, *, source_location: str
    ) -> list[tuple[str, str | None]]:
        data = parse_strict_json(
            text,
            error_message=f"Malformed package-lock.json in '{source_location}'.",
        )
        if not isinstance(data, dict):
            raise ValidationDomainError(f"Invalid package-lock.json in '{source_location}'.")
        results: list[tuple[str, str | None]] = []
        packages = data.get("packages")
        if isinstance(packages, dict):
            for pkg_path, meta in packages.items():
                if not isinstance(pkg_path, str) or not isinstance(meta, dict):
                    continue
                if "node_modules/" in pkg_path:
                    pkg_name = pkg_path.rsplit("node_modules/", 1)[-1]
                    ver = meta.get("version")
                    results.append((pkg_name, ver.strip() if isinstance(ver, str) else None))
        deps = data.get("dependencies")
        if isinstance(deps, dict):
            for pkg_name, meta in deps.items():
                if isinstance(pkg_name, str) and isinstance(meta, dict):
                    ver = meta.get("version")
                    results.append((pkg_name, ver.strip() if isinstance(ver, str) else None))
        return results

    def _parse_gomod(self, text: str, *, source_location: str) -> list[tuple[str, str | None]]:
        results: list[tuple[str, str | None]] = []
        in_block = False
        has_module_header = False
        for raw_line in text.splitlines():
            line = raw_line.split("//", 1)[0].strip()
            if not line:
                continue
            if line.startswith("module "):
                has_module_header = True
                continue
            if line.startswith("require ("):
                in_block = True
                continue
            if in_block:
                if line == ")":
                    in_block = False
                    continue
                match = _GOMOD_REQUIRE_RE.match(line)
                if match:
                    results.append((match.group(1), match.group(2)))
                continue
            if line.startswith("require "):
                match = _GOMOD_REQUIRE_RE.match(line.removeprefix("require ").strip())
                if match:
                    results.append((match.group(1), match.group(2)))
        if in_block or (not has_module_header and not results):
            raise ValidationDomainError(f"Malformed go.mod in '{source_location}'.")
        return results

    def _parse_cargo(self, text: str, *, source_location: str) -> list[tuple[str, str | None]]:
        try:
            data = tomllib.loads(text)
        except (tomllib.TOMLDecodeError, RecursionError) as exc:
            raise ValidationDomainError(f"Malformed Cargo.toml in '{source_location}'.") from exc
        if not isinstance(data, dict):
            raise ValidationDomainError(f"Invalid Cargo.toml in '{source_location}'.")
        results: list[tuple[str, str | None]] = []
        for section in ("dependencies", "dev-dependencies", "build-dependencies"):
            block = data.get(section)
            if isinstance(block, dict):
                for name, spec in block.items():
                    if not isinstance(name, str):
                        continue
                    if isinstance(spec, str):
                        results.append((name, spec.strip() or None))
                    elif isinstance(spec, dict):
                        ver = spec.get("version")
                        results.append((name, ver.strip() if isinstance(ver, str) else None))
        return results


def _split_pep508(spec: str) -> tuple[str, str | None]:
    match = _PEP508_RE.match(spec)
    if not match:
        return (spec.strip(), None)
    pkg = match.group(1).split("[", 1)[0].strip()
    rest = match.group(2).split(";", 1)[0].strip()
    if not rest:
        return (pkg, None)
    clean_ver = _REQ_SPLIT_RE.split(rest, maxsplit=1)[-1].strip() if rest else None
    return (pkg, clean_ver or rest)


def _infer_manifest_kind(source_location: str) -> str:
    lower = source_location.replace("\\", "/").rsplit("/", 1)[-1].lower()
    for known in (
        "pyproject.toml",
        "requirements.txt",
        "package.json",
        "package-lock.json",
        "go.mod",
        "cargo.toml",
    ):
        if lower == known or lower.endswith(known):
            return known
    raise ValidationDomainError(
        f"Cannot infer manifest type from source_location '{source_location}'."
    )
