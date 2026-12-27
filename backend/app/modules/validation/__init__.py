"""Security Validation module.

Allowed module dependencies: discovery, crypto_engine, tls_lab, audit.
"""

from app.modules.validation.contracts import ValidationFindingSummary, ValidationPort

__all__ = ["ValidationFindingSummary", "ValidationPort"]
