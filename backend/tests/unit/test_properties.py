"""Hypothesis property-based tests for security-critical invariants."""

import string

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import SecretStr, ValidationError

from app.core.logging import REDACTED, sanitize_log_text
from app.core.security import normalize_request_id, validate_probe_target
from tests.conftest import make_test_settings

pytestmark = pytest.mark.property

_SAFE_REQ_ID_CHARS = string.ascii_letters + string.digits + "._-"


@given(
    secret=st.text(alphabet=string.ascii_letters + string.digits + "_-", min_size=4, max_size=40)
)
def test_property_sanitize_log_text_never_emits_control_chars_or_bearer(secret: str) -> None:
    raw = f"prefix\r\nAuthorization: Bearer {secret}\x00suffix"
    cleaned = sanitize_log_text(raw)
    assert "\r" not in cleaned
    assert "\n" not in cleaned
    assert "\x00" not in cleaned
    assert secret not in cleaned
    assert REDACTED in cleaned


@given(candidate=st.text(min_size=0, max_size=120))
def test_property_normalize_request_id_always_returns_safe_identifier(candidate: str) -> None:
    result = normalize_request_id(candidate)
    assert 1 <= len(result) <= 64
    assert all(ch in _SAFE_REQ_ID_CHARS for ch in result)


@given(
    scheme=st.text(alphabet=string.ascii_lowercase, min_size=1, max_size=12).filter(
        lambda s: s not in {"postgresql"}
    )
)
def test_property_settings_reject_non_postgresql_schemes(scheme: str) -> None:
    with pytest.raises(ValidationError):
        make_test_settings(database_url=SecretStr(f"{scheme}://user:pass@localhost:5432/db"))


@given(
    ip_bytes=st.tuples(
        st.integers(0, 255), st.integers(0, 255), st.integers(0, 255), st.integers(0, 255)
    )
)
def test_property_probe_target_blocks_non_global_ipv4_by_default(
    ip_bytes: tuple[int, int, int, int],
) -> None:
    ip_str = ".".join(str(b) for b in ip_bytes)
    first, second, _, _ = ip_bytes
    is_private_or_special = (
        first in {0, 10, 127}
        or (first == 100 and 64 <= second <= 127)
        or (first == 169 and second == 254)
        or (first == 172 and 16 <= second <= 31)
        or (first == 192 and second == 168)
        or first >= 224
    )
    if is_private_or_special:
        with pytest.raises(ValueError):
            validate_probe_target(ip_str, allow_private_networks=False)
