"""Shared input identifier, pagination, and evidence sanitization helpers."""

from __future__ import annotations

import hashlib
import json
import math
import sys
from collections.abc import Mapping
from typing import Any

from app.core.errors import ValidationDomainError
from app.core.logging import (
    BEARER_PATTERN,
    KV_SECRET_PATTERN,
    PEM_PRIVATE_KEY_END_MARKER_PATTERN,
    PEM_PRIVATE_KEY_MARKER_PATTERN,
    PEM_PRIVATE_KEY_PATTERN,
    SENSITIVE_KEY_PATTERN,
    URL_CREDENTIALS_PATTERN,
    URL_SENSITIVE_QUERY_PATTERN,
)

DEFAULT_MAX_EVIDENCE_DEPTH = 16
DEFAULT_MAX_EVIDENCE_COLLECTION_ITEMS = 256
DEFAULT_MAX_EVIDENCE_TOTAL_NODES = 2048
MAX_EVIDENCE_KEY_LENGTH = 128
MAX_EVIDENCE_STRING_LENGTH = 8192
_MAX_EVIDENCE_KEY_LENGTH = MAX_EVIDENCE_KEY_LENGTH
_MAX_EVIDENCE_STRING_LENGTH = MAX_EVIDENCE_STRING_LENGTH


def ensure_no_secret_patterns(value: str, *, field_label: str) -> None:
    """Reject strings containing private-key markers, bearer tokens, URL creds, or KV secrets."""
    if (
        PEM_PRIVATE_KEY_PATTERN.search(value)
        or PEM_PRIVATE_KEY_MARKER_PATTERN.search(value)
        or PEM_PRIVATE_KEY_END_MARKER_PATTERN.search(value)
    ):
        raise ValidationDomainError(
            f"Private key material must never be persisted or exported in '{field_label}'."
        )
    if BEARER_PATTERN.search(value):
        raise ValidationDomainError(
            f"Embedded bearer credentials are forbidden in '{field_label}'."
        )
    if URL_CREDENTIALS_PATTERN.search(value):
        raise ValidationDomainError(f"Embedded URL credentials are forbidden in '{field_label}'.")
    if URL_SENSITIVE_QUERY_PATTERN.search(value):
        raise ValidationDomainError(
            f"Sensitive URL query parameters are forbidden in '{field_label}'."
        )
    if KV_SECRET_PATTERN.search(value):
        raise ValidationDomainError(
            f"Embedded secret key-value patterns are forbidden in '{field_label}'."
        )


def validate_identifier(value: str, *, field_name: str, max_length: int) -> str:
    """Validate and trim a required non-empty identifier without control characters or secrets."""
    if not isinstance(value, str):
        raise ValidationDomainError(f"{field_name} must be a non-empty string.")
    cleaned = value.strip()
    if (
        not cleaned
        or len(cleaned) > max_length
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in value)
    ):
        raise ValidationDomainError(
            f"{field_name} must be a non-empty identifier (<= {max_length} chars)."
        )
    ensure_no_secret_patterns(cleaned, field_label=field_name)
    return cleaned


def validate_optional_identifier(
    value: str | None,
    *,
    field_name: str,
    max_length: int,
) -> str | None:
    """Validate an optional identifier when non-None."""
    if value is None:
        return None
    return validate_identifier(value, field_name=field_name, max_length=max_length)


def validate_tenant_id(tenant_id: str) -> str:
    """Validate a tenant identifier against length and control-character boundaries."""
    return validate_identifier(tenant_id, field_name="tenant_id", max_length=128)


def validate_pagination(*, limit: int, offset: int) -> None:
    """Enforce bounded pagination limits across tenant-scoped repository queries."""
    if limit < 1 or limit > 200:
        raise ValidationDomainError("limit must be between 1 and 200.")
    if offset < 0:
        raise ValidationDomainError("offset must be >= 0.")


def ensure_bounded_int(value: int, *, field_label: str) -> int:
    """Reject integers exceeding Python's configured string conversion digit limit."""
    max_digits = sys.get_int_max_str_digits()
    if max_digits > 0:
        est_min_digits = max(1, int(abs(value).bit_length() * 0.30102999566398114))
        if est_min_digits > max_digits:
            raise ValidationDomainError(
                f"Integer value exceeds maximum digit limit in '{field_label}'."
            )
    try:
        str(value)
    except ValueError as exc:
        raise ValidationDomainError(
            f"Integer value exceeds maximum digit limit in '{field_label}'."
        ) from exc
    return value


def ensure_finite_float(value: float, *, field_label: str) -> float:
    """Reject non-finite floating-point values (NaN, Infinity, -Infinity)."""
    if not math.isfinite(value):
        raise ValidationDomainError(f"Non-finite numeric value is forbidden in '{field_label}'.")
    return value


def _reject_non_finite_json_constant(constant: str) -> Any:
    raise ValidationDomainError(f"Non-finite JSON constant '{constant}' is forbidden.")


def parse_strict_json(raw_text: str, *, error_message: str) -> Any:
    """Parse RFC 8259 JSON strictly, rejecting NaN/Infinity constants and oversized ints."""
    try:
        return json.loads(raw_text, parse_constant=_reject_non_finite_json_constant)
    except ValidationDomainError:
        raise
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise ValidationDomainError(error_message) from exc


def _check_evidence_value(
    value: Any,
    *,
    field_label: str,
    max_depth: int,
    max_items: int,
    max_total_nodes: int,
    key: str | None = None,
    depth: int = 0,
    node_counter: list[int] | None = None,
) -> Any:
    if depth > max_depth:
        raise ValidationDomainError(f"{field_label} exceeds maximum nesting depth ({max_depth}).")
    counter = node_counter if node_counter is not None else [0]
    counter[0] += 1
    if counter[0] > max_total_nodes:
        raise ValidationDomainError(
            f"{field_label} exceeds maximum total element count ({max_total_nodes})."
        )

    if key is not None:
        if (
            not key.strip()
            or len(key) > _MAX_EVIDENCE_KEY_LENGTH
            or any(ch in key for ch in ("\r", "\n", "\x00"))
        ):
            raise ValidationDomainError(f"{field_label} keys must be valid 1..128 char names.")
        if SENSITIVE_KEY_PATTERN.search(key):
            raise ValidationDomainError(
                f"Sensitive key '{key}' is forbidden in persisted assessment evidence."
            )

    if isinstance(value, Mapping):
        if len(value) > max_items:
            raise ValidationDomainError(
                f"{field_label} mapping exceeds maximum entry count ({max_items})."
            )
        return {
            str(k): _check_evidence_value(
                v,
                field_label=field_label,
                max_depth=max_depth,
                max_items=max_items,
                max_total_nodes=max_total_nodes,
                key=str(k),
                depth=depth + 1,
                node_counter=counter,
            )
            for k, v in value.items()
        }
    if isinstance(value, list | tuple):
        if len(value) > max_items:
            raise ValidationDomainError(
                f"{field_label} list exceeds maximum item count ({max_items})."
            )
        return [
            _check_evidence_value(
                item,
                field_label=field_label,
                max_depth=max_depth,
                max_items=max_items,
                max_total_nodes=max_total_nodes,
                depth=depth + 1,
                node_counter=counter,
            )
            for item in value
        ]
    if isinstance(value, str):
        if len(value) > _MAX_EVIDENCE_STRING_LENGTH:
            raise ValidationDomainError(
                f"{field_label} string value exceeds maximum length "
                f"({_MAX_EVIDENCE_STRING_LENGTH})."
            )
        ensure_no_secret_patterns(value, field_label=field_label)
        return value
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return ensure_bounded_int(value, field_label=field_label)
    if isinstance(value, float):
        return ensure_finite_float(value, field_label=field_label)
    raise ValidationDomainError(
        f"Unsupported value type '{type(value).__name__}' in '{field_label}'."
    )


def sanitize_evidence_metadata(
    evidence: Mapping[str, Any] | None,
    *,
    field_label: str = "evidence_metadata",
    max_depth: int = DEFAULT_MAX_EVIDENCE_DEPTH,
    max_items: int = DEFAULT_MAX_EVIDENCE_COLLECTION_ITEMS,
    max_total_nodes: int = DEFAULT_MAX_EVIDENCE_TOTAL_NODES,
) -> dict[str, Any]:
    """Validate and copy non-secret JSON metadata before database persistence."""
    if not evidence:
        return {}
    checked = _check_evidence_value(
        dict(evidence),
        field_label=field_label,
        max_depth=max_depth,
        max_items=max_items,
        max_total_nodes=max_total_nodes,
        depth=0,
        node_counter=[0],
    )
    if not isinstance(checked, dict):
        raise ValidationDomainError(f"{field_label} must be a JSON object.")
    return checked


def derive_bounded_request_id(base: str, *, suffix: str, max_length: int = 64) -> str:
    """Derive a child request identifier strictly within ``max_length`` (PostgreSQL safe)."""
    candidate = f"{base}{suffix}"
    if len(candidate) <= max_length:
        return candidate
    digest = hashlib.sha256(candidate.encode("utf-8")).hexdigest()[:12]
    prefix_len = max(1, max_length - len(suffix) - 13)
    return f"{base[:prefix_len]}-{digest}{suffix}"
