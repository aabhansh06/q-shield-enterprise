"""RS256 Bearer JWT authentication, tenant claim verification, and RBAC dependencies."""

from __future__ import annotations

import logging
import re
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from typing import Any, Protocol

import jwt
from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from app.core.config import Settings
from app.core.errors import AuthenticationError, AuthorizationError

logger = logging.getLogger(__name__)

_ALLOWED_JWT_ALGORITHMS: tuple[str, ...] = ("RS256",)
_MAX_BEARER_TOKEN_BYTES = 8192
_SAFE_TENANT_ID_PATTERN = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._:-]{0,127}$")
_SAFE_CLAIM_STR_PATTERN = re.compile(r"^[^\r\n\x00]{1,128}$")

_bearer_scheme = HTTPBearer(
    scheme_name="BearerAuth",
    description="RS256 OIDC/IdP Bearer JWT",
    auto_error=False,
)


def _validate_safe_identifier(value: str, *, field_name: str, max_length: int) -> str:
    cleaned = value.strip()
    if not cleaned or len(cleaned) > max_length or any(ch in value for ch in ("\r", "\n", "\x00")):
        raise ValueError(
            f"{field_name} must be a non-empty safe identifier (<= {max_length} chars)"
        )
    return cleaned


class AuthenticatedPrincipal(BaseModel):
    """Immutable authenticated caller context derived strictly from verified JWT claims."""

    model_config = ConfigDict(frozen=True)

    subject: str = Field(min_length=1, max_length=128)
    tenant_id: str = Field(min_length=1, max_length=128)
    roles: frozenset[str] = Field(default_factory=frozenset)
    permissions: frozenset[str] = Field(default_factory=frozenset)
    issuer: str = Field(min_length=1, max_length=512)
    audience: tuple[str, ...] = Field(default=())
    expires_at: datetime
    issued_at: datetime | None = None
    token_id: str | None = Field(default=None, max_length=128)

    @field_validator("subject")
    @classmethod
    def _validate_subject(cls, value: str) -> str:
        return _validate_safe_identifier(value, field_name="subject", max_length=128)

    @field_validator("tenant_id")
    @classmethod
    def _validate_tenant_id(cls, value: str) -> str:
        if not _SAFE_TENANT_ID_PATTERN.fullmatch(value):
            raise ValueError("tenant_id must be a valid non-empty tenant identifier")
        return value

    @property
    def actor_id(self) -> str:
        """Canonical actor identifier for correlation and audit attribution."""
        return self.subject

    def has_permission(self, permission: str) -> bool:
        """Return True if the authenticated principal holds the given permission."""
        return permission in self.permissions

    def has_all_permissions(self, required: Iterable[str]) -> bool:
        """Return True only when every required permission is present."""
        return all(perm in self.permissions for perm in required)


def _parse_claim_string_set(payload: dict[str, Any], claim_name: str) -> frozenset[str] | None:
    if claim_name not in payload:
        return None
    raw_claim = payload[claim_name]
    if not isinstance(raw_claim, list) or not all(isinstance(item, str) for item in raw_claim):
        raise AuthenticationError("Invalid authorization claims in token.")

    parsed: set[str] = set()
    for item in raw_claim:
        cleaned = item.strip()
        if not cleaned or not _SAFE_CLAIM_STR_PATTERN.fullmatch(item):
            raise AuthenticationError("Invalid authorization claims in token.")
        parsed.add(cleaned)
    return frozenset(parsed)


def _normalize_audience_claim(raw_aud: Any) -> tuple[str, ...]:
    if isinstance(raw_aud, str) and raw_aud.strip():
        return (raw_aud.strip(),)
    if isinstance(raw_aud, list) and all(
        isinstance(item, str) and item.strip() for item in raw_aud
    ):
        return tuple(item.strip() for item in raw_aud)
    raise AuthenticationError("Invalid audience claim in token.")


class JwtTokenVerifier:
    """Verifies RS256 Bearer JWTs against a configured OIDC JWKS endpoint."""

    def __init__(
        self,
        *,
        jwks_url: str,
        issuer: str,
        audience: str,
        cache_ttl_seconds: int = 300,
        timeout_seconds: float = 5.0,
        leeway_seconds: int = 30,
        jwk_client: jwt.PyJWKClient | None = None,
    ) -> None:
        self._jwks_url = jwks_url
        self._issuer = issuer
        self._audience = audience
        self._leeway_seconds = leeway_seconds
        self._jwk_client = (
            jwk_client
            if jwk_client is not None
            else jwt.PyJWKClient(
                jwks_url,
                cache_jwk_set=True,
                lifespan=float(cache_ttl_seconds),
                timeout=timeout_seconds,
            )
        )

    @classmethod
    def from_settings(cls, settings: Settings) -> JwtTokenVerifier | None:
        """Build a verifier from validated Settings, or return None if unconfigured."""
        if (
            settings.auth_jwks_url is None
            or settings.auth_issuer is None
            or settings.auth_audience is None
        ):
            return None
        return cls(
            jwks_url=settings.auth_jwks_url,
            issuer=settings.auth_issuer,
            audience=settings.auth_audience,
            cache_ttl_seconds=settings.auth_jwks_cache_ttl_seconds,
            timeout_seconds=settings.auth_jwks_timeout_seconds,
            leeway_seconds=settings.auth_leeway_seconds,
        )

    def verify_token(self, token: str) -> AuthenticatedPrincipal:
        """Cryptographically verify an RS256 JWT and validate all required claims."""
        if (
            not token
            or len(token) > _MAX_BEARER_TOKEN_BYTES
            or any(ch in token for ch in ("\r", "\n", "\x00", " ", "\t"))
        ):
            raise AuthenticationError("Invalid bearer credentials.")

        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as exc:
            logger.warning("Rejected malformed JWT header (%s)", type(exc).__name__)
            raise AuthenticationError("Invalid or expired credentials.") from exc

        alg = header.get("alg")
        kid = header.get("kid")
        if alg != "RS256" or not isinstance(kid, str) or not kid.strip():
            logger.warning("Rejected JWT with unsupported algorithm or missing kid")
            raise AuthenticationError("Invalid or expired credentials.")

        try:
            signing_key = self._jwk_client.get_signing_key_from_jwt(token)
        except (jwt.PyJWKClientError, jwt.PyJWKError, OSError, TimeoutError) as exc:
            logger.warning("JWKS signing key lookup failed (%s)", type(exc).__name__)
            raise AuthenticationError("Invalid or expired credentials.") from exc

        try:
            payload = jwt.decode(
                token,
                signing_key.key,
                algorithms=list(_ALLOWED_JWT_ALGORITHMS),
                issuer=self._issuer,
                audience=self._audience,
                leeway=self._leeway_seconds,
                options={
                    "require": ["exp", "iss", "aud", "sub"],
                    "verify_signature": True,
                    "verify_exp": True,
                    "verify_nbf": True,
                    "verify_iss": True,
                    "verify_aud": True,
                },
            )
        except jwt.InvalidTokenError as exc:
            logger.warning("Bearer token verification failed (%s)", type(exc).__name__)
            raise AuthenticationError("Invalid or expired credentials.") from exc

        if not isinstance(payload, dict):
            raise AuthenticationError("Invalid or expired credentials.")

        return self._build_principal(payload)

    def _build_principal(self, payload: dict[str, Any]) -> AuthenticatedPrincipal:
        raw_sub = payload.get("sub")
        raw_tenant = payload.get("tenant_id")
        raw_iss = payload.get("iss")
        raw_exp = payload.get("exp")
        raw_jti = payload.get("jti")

        if not isinstance(raw_sub, str) or not isinstance(raw_tenant, str):
            raise AuthenticationError("Token is missing required identity claims.")
        if not isinstance(raw_iss, str) or not isinstance(raw_exp, int | float):
            raise AuthenticationError("Token is missing required standard claims.")
        if raw_jti is not None and (
            not isinstance(raw_jti, str) or not _SAFE_CLAIM_STR_PATTERN.fullmatch(raw_jti)
        ):
            raise AuthenticationError("Invalid token identifier claim.")

        roles = _parse_claim_string_set(payload, "roles")
        permissions = _parse_claim_string_set(payload, "permissions")
        if roles is None and permissions is None:
            raise AuthenticationError("Token is missing required authorization claims.")

        audiences = _normalize_audience_claim(payload.get("aud"))
        expires_at = datetime.fromtimestamp(float(raw_exp), tz=UTC)
        raw_iat = payload.get("iat")
        issued_at = (
            datetime.fromtimestamp(float(raw_iat), tz=UTC)
            if isinstance(raw_iat, int | float)
            else None
        )

        try:
            return AuthenticatedPrincipal(
                subject=raw_sub,
                tenant_id=raw_tenant,
                roles=roles if roles is not None else frozenset(),
                permissions=permissions if permissions is not None else frozenset(),
                issuer=raw_iss,
                audience=audiences,
                expires_at=expires_at,
                issued_at=issued_at,
                token_id=raw_jti,
            )
        except ValidationError as exc:
            logger.warning("Token claims failed validation (%s)", type(exc).__name__)
            raise AuthenticationError("Invalid token claims.") from exc


def create_token_verifier(settings: Settings) -> JwtTokenVerifier | None:
    """Create the application JWT verifier from Settings without eager network calls."""
    return JwtTokenVerifier.from_settings(settings)


class TokenRevocationChecker(Protocol):
    """Optional runtime revocation check hook (user suspension / session revocation)."""

    def is_principal_revoked(self, principal: AuthenticatedPrincipal) -> bool: ...


def get_current_principal(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
) -> AuthenticatedPrincipal:
    """Authenticate the caller from a verified RS256 Bearer JWT, failing closed."""
    verifier: JwtTokenVerifier | None = getattr(request.app.state, "token_verifier", None)
    if verifier is None:
        logger.warning("Authentication rejected: auth provider is not configured")
        raise AuthenticationError("Authentication is not configured.")

    if (
        credentials is None
        or credentials.scheme.lower() != "bearer"
        or not credentials.credentials.strip()
    ):
        raise AuthenticationError("Missing or invalid bearer credentials.")

    principal = verifier.verify_token(credentials.credentials)
    checker: TokenRevocationChecker | None = getattr(
        request.app.state, "token_revocation_checker", None
    )
    if checker is not None and checker.is_principal_revoked(principal):
        logger.warning(
            "Rejected revoked session/user subject=%s tenant=%s",
            principal.subject,
            principal.tenant_id,
        )
        raise AuthenticationError("Session or account credentials have been revoked.")
    return principal


def require_permissions(
    *required_permissions: str,
) -> Callable[..., AuthenticatedPrincipal]:
    """Build a FastAPI dependency enforcing required RBAC permissions."""
    cleaned = tuple(p.strip() for p in required_permissions if p and p.strip())
    if not cleaned or len(cleaned) != len(required_permissions):
        raise ValueError("require_permissions requires one or more non-empty permission names")

    def _enforce_permissions(
        principal: AuthenticatedPrincipal = Depends(get_current_principal),
    ) -> AuthenticatedPrincipal:
        if not principal.has_all_permissions(cleaned):
            logger.warning(
                "Authorization denied for subject=%s tenant=%s",
                principal.subject,
                principal.tenant_id,
            )
            raise AuthorizationError("Insufficient permissions for requested operation.")
        return principal

    return _enforce_permissions
