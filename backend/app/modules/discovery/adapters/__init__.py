"""Offline discovery adapters package."""

from app.modules.discovery.adapters.base import (
    DiscoveryAdapter,
    RawObservedAsset,
    ensure_no_private_key_material,
)
from app.modules.discovery.adapters.cbom_import import CbomImportAdapter
from app.modules.discovery.adapters.dependencies import DependencyManifestAdapter
from app.modules.discovery.adapters.tls_config import TlsConfigAdapter
from app.modules.discovery.adapters.x509 import X509CertificateAdapter

__all__ = [
    "CbomImportAdapter",
    "DependencyManifestAdapter",
    "DiscoveryAdapter",
    "RawObservedAsset",
    "TlsConfigAdapter",
    "X509CertificateAdapter",
    "ensure_no_private_key_material",
]
