from kwrap.wrap import (
    BLOCK_SIZE,
    check_block_alignment,
    check_key_length,
    check_truncation,
    unwrap,
    wrap,
    wrap_batch,
)

KEK = bytes.fromhex("00112233445566778899aabbccddeeff")
POLICY = {
    "min_key_len": 16,
    "require_integrity": True,
    "require_alignment": True,
}


def test_key_length_below_policy_is_rejected():
    assert check_key_length(b"k" * 8, POLICY) is False


def test_misaligned_data_is_rejected():
    assert check_block_alignment(b"x" * (BLOCK_SIZE + 1)) is False


def test_wrap_unwrap_roundtrip():
    key = b"k" * 16

    assert unwrap(KEK, wrap(KEK, key), POLICY) == key


def test_truncated_wrapping_is_detected():
    wrapped = wrap(KEK, b"v" * 16)

    assert check_truncation(wrapped[: len(wrapped) // 2], len(wrapped)) is False


def test_batch_requests_are_independent():
    first = b"A" * 16
    second = b"B" * 16
    first_wrapped = wrap(KEK, first)
    second_wrapped = wrap(KEK, second)

    result = wrap_batch(
        [
            {"id": "first", "kek": KEK, "wrapped": first_wrapped},
            {"id": "second", "kek": KEK, "wrapped": second_wrapped},
        ],
        POLICY,
    )

    assert result["first"]["key"] == unwrap(KEK, first_wrapped, POLICY)
    assert result["second"]["key"] == unwrap(KEK, second_wrapped, POLICY)