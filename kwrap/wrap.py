"""Symmetric key wrapping and policy validation helpers.

Wire format of a wrapped key::

    tag (TAG_SIZE bytes) || ciphertext (N * BLOCK_SIZE bytes)

The tag is a keyed MAC over *every* ciphertext block, so any truncation,
extension or modification of the wrapping makes the integrity check fail
and :func:`unwrap` rejects the whole message instead of returning partial
key material.  Wrapping is deterministic: the same key under the same KEK
always produces the same wrapped value, which still unwraps to the
original key.
"""

from __future__ import annotations

import hashlib
import hmac
from typing import Any, Mapping

BLOCK_SIZE = 8
TAG_SIZE = 8
IV_SIZE = 8

# Dedicated, fixed initial value for the key-wrap keystream.  Keeping it
# constant makes wrapping deterministic while the keyed HMAC keystream
# still binds every output to the KEK.
_WRAP_IV = b"\xa6" * IV_SIZE

DEFAULT_POLICY: dict[str, Any] = {
    "min_key_len": 16,
    "require_integrity": True,
    "require_alignment": True,
}

__all__ = [
    "BLOCK_SIZE",
    "DEFAULT_POLICY",
    "KeyWrapError",
    "check_block_alignment",
    "check_integrity",
    "check_key_length",
    "check_truncation",
    "unwrap",
    "validate_policy",
    "wrap",
    "wrap_batch",
]


class KeyWrapError(ValueError):
    """Raised when wrapped key material cannot be accepted."""


def _as_bytes(value: Any, name: str) -> bytes:
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise TypeError(f"{name} must be bytes-like")
    return bytes(value)


def _xor(left: bytes, right: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(left, right))


def _keystream(kek: bytes, iv: bytes, length: int) -> bytes:
    output = bytearray()
    counter = 0
    while len(output) < length:
        output.extend(
            hmac.new(
                kek,
                b"kw-stream" + iv + counter.to_bytes(4, "big"),
                hashlib.sha256,
            ).digest()
        )
        counter += 1
    return bytes(output[:length])


def _integrity_tag(kek: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    """Keyed integrity tag covering the complete ciphertext (all blocks)."""
    return hmac.new(
        kek,
        b"kw-tag" + iv + ciphertext,
        hashlib.sha256,
    ).digest()[:TAG_SIZE]


def _parse_wrapped(wrapped: bytes) -> tuple[bytes, bytes, int]:
    """Split a wrapped value into tag, ciphertext and block count.

    Raises KeyWrapError for any structure that is too short, has a
    partial trailing block or otherwise cannot contain whole blocks.
    """
    if len(wrapped) < TAG_SIZE + BLOCK_SIZE:
        raise KeyWrapError("wrapped key is too short")
    body_length = len(wrapped) - TAG_SIZE
    if body_length % BLOCK_SIZE != 0:
        raise KeyWrapError("wrapped key contains a partial block")
    tag = wrapped[:TAG_SIZE]
    ciphertext = wrapped[TAG_SIZE:]
    return tag, ciphertext, body_length // BLOCK_SIZE


def _policy_minimum(policy: Any) -> int:
    if isinstance(policy, Mapping):
        minimum = policy.get("min_key_len", 0)
        if isinstance(minimum, int) and not isinstance(minimum, bool) and minimum > 0:
            return minimum
    return 0


def check_key_length(key: Any, policy: Mapping[str, Any]) -> bool:
    """Return whether key material satisfies the configured minimum length."""
    try:
        raw_key = _as_bytes(key, "key")
    except TypeError:
        return False
    return len(raw_key) >= _policy_minimum(policy)


def check_block_alignment(data: Any) -> bool:
    """Return whether data is composed of complete wrapping blocks."""
    try:
        raw_data = _as_bytes(data, "data")
    except TypeError:
        return False
    return len(raw_data) > 0 and len(raw_data) % BLOCK_SIZE == 0


def wrap(kek: Any, key: Any) -> bytes:
    """Wrap key material under a key-encryption key.

    The key must fill whole blocks; no silent padding is added.  Output
    length is ``len(key) + TAG_SIZE`` and is a multiple of BLOCK_SIZE.
    """
    raw_kek = _as_bytes(kek, "kek")
    raw_key = _as_bytes(key, "key")

    if not check_block_alignment(raw_key):
        raise KeyWrapError(
            "key material must be a positive whole number of blocks"
        )

    ciphertext = _xor(raw_key, _keystream(raw_kek, _WRAP_IV, len(raw_key)))
    tag = _integrity_tag(raw_kek, _WRAP_IV, ciphertext)
    return tag + ciphertext


def check_integrity(wrapped: Any, kek: Any) -> bool:
    """Return whether the wrapped key carries a valid integrity value.

    The tag is recomputed over every ciphertext block, so truncation or
    modification of any block fails the check.
    """
    try:
        raw_wrapped = _as_bytes(wrapped, "wrapped")
        raw_kek = _as_bytes(kek, "kek")
        tag, ciphertext, _block_count = _parse_wrapped(raw_wrapped)
    except (TypeError, KeyWrapError):
        return False

    expected = _integrity_tag(raw_kek, _WRAP_IV, ciphertext)
    return hmac.compare_digest(tag, expected)


def unwrap(kek: Any, wrapped: Any, policy: Mapping[str, Any]) -> bytes:
    """Unwrap key material and return the recovered key bytes.

    Any malformed, truncated, extended or tampered input raises
    KeyWrapError; partial key material is never returned.
    """
    raw_kek = _as_bytes(kek, "kek")
    raw_wrapped = _as_bytes(wrapped, "wrapped")

    tag, ciphertext, _block_count = _parse_wrapped(raw_wrapped)

    expected_tag = _integrity_tag(raw_kek, _WRAP_IV, ciphertext)
    if not hmac.compare_digest(tag, expected_tag):
        raise KeyWrapError("integrity check failed")

    key = _xor(ciphertext, _keystream(raw_kek, _WRAP_IV, len(ciphertext)))

    minimum = _policy_minimum(policy)
    if len(key) < minimum:
        raise KeyWrapError("key material is shorter than the policy minimum")

    return key


def check_truncation(wrapped: Any, expected_len: int) -> bool:
    """Return whether the wrapped value has exactly the expected length."""
    try:
        raw_wrapped = _as_bytes(wrapped, "wrapped")
    except TypeError:
        return False

    if len(raw_wrapped) != expected_len:
        return False
    if len(raw_wrapped) < TAG_SIZE + BLOCK_SIZE:
        return False
    return (len(raw_wrapped) - TAG_SIZE) % BLOCK_SIZE == 0


def validate_policy(policy: Any) -> list[str]:
    """Return issue codes for security controls missing from a policy."""
    issues: list[str] = []
    if not isinstance(policy, Mapping):
        return issues

    minimum = policy.get("min_key_len", 0)
    if not isinstance(minimum, int) or isinstance(minimum, bool) or minimum <= 0:
        issues.append("missing_min_length")

    if not policy.get("require_alignment", False):
        issues.append("missing_alignment")

    if not policy.get("require_integrity", False):
        issues.append("missing_integrity")

    return issues


def wrap_batch(items: Any, policy: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """Process a batch of wrapped key requests.

    Each request is unwrapped independently: one request's failure never
    affects another request's result and no key material is shared.
    """
    results: dict[str, dict[str, Any]] = {}

    for item in items:
        request_id = item["id"]
        try:
            key = unwrap(
                item["kek"],
                item["wrapped"],
                item.get("policy", policy),
            )
        except Exception as exc:  # noqa: BLE001 - batch isolates failures
            results[request_id] = {"ok": False, "key": b"", "error": str(exc)}
        else:
            results[request_id] = {"ok": True, "key": key}

    return results
