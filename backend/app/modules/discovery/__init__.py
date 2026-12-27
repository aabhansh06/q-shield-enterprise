"""Cryptographic Discovery and CBOM module.

Allowed module dependencies: crypto_engine, audit.
"""

from app.modules.discovery.adapters import (
    CbomImportAdapter,
    DependencyManifestAdapter,
    RawObservedAsset,
    TlsConfigAdapter,
    X509CertificateAdapter,
)
from app.modules.discovery.cbom import (
    CycloneDxCbomBuilder,
    CycloneDxCbomDocument,
    compute_risk_summary,
    validate_cyclonedx_cbom,
)
from app.modules.discovery.contracts import (
    MAX_CBOM_COLLECTION_ITEMS,
    MAX_CBOM_DOCUMENT_DEPTH,
    MAX_CBOM_EXPORT_BYTES,
    MAX_CBOM_TOTAL_NODES,
    CbomAssetSummary,
    CbomSnapshot,
    CbomSnapshotMetadata,
    CbomSnapshotSummary,
    CryptoAssetType,
    DiscoveredAsset,
    DiscoveredAssetCreate,
    DiscoveryJob,
    DiscoveryJobStatus,
    DiscoveryPort,
    DiscoveryTarget,
    DiscoveryTargetCreate,
    DiscoveryTargetType,
    DiscoveryTriggerType,
)
from app.modules.discovery.normalizer import DiscoveryNormalizer
from app.modules.discovery.repository import (
    CbomSnapshotRepository,
    CryptoAssetRepository,
    DiscoveryJobRepository,
    DiscoveryTargetRepository,
)
from app.modules.discovery.service import (
    DiscoveryJobResults,
    DiscoveryService,
    OfflineDiscoveryResult,
)

__all__ = [
    "MAX_CBOM_COLLECTION_ITEMS",
    "MAX_CBOM_DOCUMENT_DEPTH",
    "MAX_CBOM_EXPORT_BYTES",
    "MAX_CBOM_TOTAL_NODES",
    "CbomAssetSummary",
    "CbomImportAdapter",
    "CbomSnapshot",
    "CbomSnapshotMetadata",
    "CbomSnapshotRepository",
    "CbomSnapshotSummary",
    "CryptoAssetRepository",
    "CryptoAssetType",
    "CycloneDxCbomBuilder",
    "CycloneDxCbomDocument",
    "DependencyManifestAdapter",
    "DiscoveredAsset",
    "DiscoveredAssetCreate",
    "DiscoveryJob",
    "DiscoveryJobRepository",
    "DiscoveryJobResults",
    "DiscoveryJobStatus",
    "DiscoveryNormalizer",
    "DiscoveryPort",
    "DiscoveryService",
    "DiscoveryTarget",
    "DiscoveryTargetCreate",
    "DiscoveryTargetRepository",
    "DiscoveryTargetType",
    "DiscoveryTriggerType",
    "OfflineDiscoveryResult",
    "RawObservedAsset",
    "TlsConfigAdapter",
    "X509CertificateAdapter",
    "compute_risk_summary",
    "validate_cyclonedx_cbom",
]
