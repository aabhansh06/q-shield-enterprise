"""Authoritative NIST and cryptographic standards provenance catalog for HNDL risk."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict


class StandardsBasisType(StrEnum):
    """Distinguishes mandatory cryptographic standards from transition guidance or policy."""

    MANDATORY_STANDARD = "mandatory_standard"
    TRANSITION_GUIDANCE = "transition_guidance"
    ORGANIZATIONAL_BASELINE = "organizational_baseline"


class StandardsReference(BaseModel):
    """Immutable bibliographic reference to an authoritative cryptographic standard or guide."""

    model_config = ConfigDict(frozen=True)

    source_id: str
    title: str
    version_or_status: str
    publication_date: str
    url: str
    basis_type: StandardsBasisType
    applicability_note: str


STANDARDS_CATALOG: dict[str, StandardsReference] = {
    "NIST-FIPS-203": StandardsReference(
        source_id="NIST-FIPS-203",
        title="Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)",
        version_or_status="Final Federal Information Processing Standard",
        publication_date="2024-08-13",
        url="https://csrc.nist.gov/pubs/fips/203/final",
        basis_type=StandardsBasisType.MANDATORY_STANDARD,
        applicability_note=(
            "Authoritative PQC key-encapsulation standard (ML-KEM-512, ML-KEM-768, ML-KEM-1024) "
            "for quantum-resistant shared-secret establishment; never for direct bulk encryption."
        ),
    ),
    "NIST-FIPS-204": StandardsReference(
        source_id="NIST-FIPS-204",
        title="Module-Lattice-Based Digital Signature Standard (ML-DSA)",
        version_or_status="Final Federal Information Processing Standard",
        publication_date="2024-08-13",
        url="https://csrc.nist.gov/pubs/fips/204/final",
        basis_type=StandardsBasisType.MANDATORY_STANDARD,
        applicability_note=(
            "Authoritative primary PQC digital signature standard (ML-DSA-44, ML-DSA-65, "
            "ML-DSA-87) for authentication, certificates, and artifact signing."
        ),
    ),
    "NIST-FIPS-205": StandardsReference(
        source_id="NIST-FIPS-205",
        title="Stateless Hash-Based Digital Signature Standard (SLH-DSA)",
        version_or_status="Final Federal Information Processing Standard",
        publication_date="2024-08-13",
        url="https://csrc.nist.gov/pubs/fips/205/final",
        basis_type=StandardsBasisType.MANDATORY_STANDARD,
        applicability_note=(
            "Conservative hash-based PQC digital signature standard for long-lived trust "
            "anchors, root CAs, firmware signing, and durable audit evidence."
        ),
    ),
    "NIST-IR-8547": StandardsReference(
        source_id="NIST-IR-8547",
        title="Transition to Post-Quantum Cryptography Standards",
        version_or_status="Final NIST Internal Report",
        publication_date="2026-10-27",
        url="https://csrc.nist.gov/publications/detail/nist/ir/8547/final",
        basis_type=StandardsBasisType.TRANSITION_GUIDANCE,
        applicability_note=(
            "NIST transition guidance planning deprecation of quantum-vulnerable public-key "
            "cryptography after 2030 and disallowance by 2035; cites guidance milestones rather "
            "than empirical quantum-computer break probabilities or exact arrival dates."
        ),
    ),
    "NIST-FIPS-197": StandardsReference(
        source_id="NIST-FIPS-197",
        title="Advanced Encryption Standard (AES)",
        version_or_status="Updated Federal Information Processing Standard (Upd. 1)",
        publication_date="2023-05-09",
        url="https://csrc.nist.gov/pubs/fips/197/upd1/final",
        basis_type=StandardsBasisType.MANDATORY_STANDARD,
        applicability_note=(
            "Symmetric block cipher specification; AES-256 provides bulk confidentiality only when "
            "symmetric keys are established or wrapped using quantum-resistant key establishment."
        ),
    ),
}


def get_standards_references(*source_ids: str) -> tuple[StandardsReference, ...]:
    """Return deduplicated StandardsReference entries in deterministic order."""
    selected: list[StandardsReference] = []
    seen: set[str] = set()
    for sid in source_ids:
        if sid in seen:
            continue
        ref = STANDARDS_CATALOG.get(sid)
        if ref is not None:
            seen.add(sid)
            selected.append(ref)
    return tuple(selected)
