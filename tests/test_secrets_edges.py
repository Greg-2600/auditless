"""Deterministic offline tests for auditless/secrets.py covering edge cases.

Covers empty, missing, malformed, and unreadable inputs, redaction/masking boundaries,
using fake placeholder values only and no real credentials or network.
"""

import pytest

from auditless.secrets import (
    FERNET_PREFIX,
    SecretBox,
    load_master_key,
    require_master_key,
)

try:
    from cryptography.fernet import Fernet

    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False

needs_crypto = pytest.mark.skipif(not HAS_CRYPTO, reason="cryptography required")


def _fake_key():
    return Fernet.generate_key().decode("ascii")


def test_secret_box_empty_and_missing_inputs():
    """Empty and missing/none-like string inputs handled correctly without errors."""
    box_unconfigured = SecretBox(None)
    assert box_unconfigured.encrypt("") == ""
    assert box_unconfigured.decrypt("") == ""
    assert box_unconfigured.is_encrypted("") is False

    if HAS_CRYPTO:
        box_configured = SecretBox(_fake_key())
        assert box_configured.encrypt("") != ""
        # Decrypting empty or short non-fernet string returns as-is
        assert box_configured.decrypt("") == ""
        assert box_configured.decrypt("   ") == "   "
        assert box_configured.is_encrypted("") is False


@needs_crypto
def test_secret_box_malformed_and_unreadable_inputs():
    """Malformed, corrupted, truncated, or foreign fernet tokens fall back gracefully."""
    box = SecretBox(_fake_key())
    foreign_box = SecretBox(_fake_key())
    valid_token = box.encrypt("fake-secret-value")

    # Malformed / truncated tokens
    truncated = valid_token[:10]
    corrupted_padding = valid_token[:-2] + "=="
    foreign_token = foreign_box.encrypt("other-secret")
    plain_text_like_prefix = FERNET_PREFIX + "not-actually-a-fernet-token"
    random_garbage = "gAAAAA_totally_invalid_token_format_string"

    for bad_input in (
        truncated,
        corrupted_padding,
        foreign_token,
        plain_text_like_prefix,
        random_garbage,
    ):
        assert box.is_encrypted(bad_input) is True
        # Should catch invalid token / error and return input as-is rather than crashing
        assert box.decrypt(bad_input) == bad_input


@needs_crypto
def test_secret_box_redaction_and_masking_boundaries():
    """Ensure sensitive contents do not leak in representations or logs, and boundaries are strict."""
    box = SecretBox(_fake_key())
    secret_value = "super-secret-production-token-12345"
    token = box.encrypt(secret_value)

    # Token must not contain plaintext secret
    assert secret_value not in token
    assert token.startswith(FERNET_PREFIX)

    # Decrypted value must match original exactly
    assert box.decrypt(token) == secret_value

    # Partial prefix match without Fernet structure
    almost_prefix = "gAAAA"
    assert box.is_encrypted(almost_prefix) is False
    assert box.decrypt(almost_prefix) == almost_prefix


def test_load_master_key_env_edges(monkeypatch):
    """load_master_key handles missing, empty, or whitespace environment variables."""
    monkeypatch.delenv("AUDITLESS_MASTER_KEY", raising=False)
    assert load_master_key() is None

    monkeypatch.setenv("AUDITLESS_MASTER_KEY", "")
    assert load_master_key() is None

    monkeypatch.setenv("AUDITLESS_MASTER_KEY", "   ")
    # load_master_key returns the string if present, require_master_key validates it
    assert load_master_key() == "   "


@needs_crypto
def test_require_master_key_edge_cases(monkeypatch):
    """require_master_key correctly refuses invalid/whitespace keys and accepts valid keys."""
    monkeypatch.setenv("AUDITLESS_MASTER_KEY", "   ")
    with pytest.raises(RuntimeError, match="invalid"):
        require_master_key()

    monkeypatch.setenv("AUDITLESS_MASTER_KEY", _fake_key())
    box = require_master_key()
    assert box.enabled is True
