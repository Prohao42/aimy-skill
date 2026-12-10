"""Tests for the pure-Python slowAES challenge solver (audit H-1 fix).

The solver no longer downloads the target's aes.js and no longer spawns
node: it decrypts AES-CBC natively with the ``cryptography`` library,
mirroring the reference slowAES ``decrypt(data, 2 /* CBC */, key, iv)``
semantics (standard AES-CBC + slowAES' lenient PKCS#7-style unpadding).

Vectors below were generated with the reference slowAES implementation
(slowAES project, Apache-2.0) run under node; the first one is additionally
the NIST SP 800-38A AES-128-CBC test vector. The tampered-ciphertext cases
prove a modified challenge cannot yield a valid cookie.
"""

import re

import pytest

from tools.challenge import detect_challenge, slow_aes_cbc_decrypt, solve_challenge, solve_with_node

# (key_hex, iv_hex, ciphertext_hex, plaintext_hex)
VECTORS = [
    # NIST SP 800-38A AES-128-CBC vector (16-byte key / 16-byte plaintext).
    (
        "2b7e151628aed2a6abf7158809cf4f3c",
        "000102030405060708090a0b0c0d0e0f",
        "7649abac8119b246cee98e9b12e9197d8964e0b149c10b7b682e6e39aaeb731c",
        "6bc1bee22e409f96e93d7e117393172a",
    ),
    # 16-byte key, 16-byte plaintext.
    (
        "00112233445566778899aabbccddeeff",
        "0102030405060708090a0b0c0d0e0f10",
        "29d3d1b6edbd592b6bfb36b2d3dab5c686b11aeadfe04e10ffd35391cac615b6",
        "00112233445566778899aabbccddeeff",
    ),
    # 24-byte key (AES-192), 12-byte plaintext ("Hello World!").
    (
        "00112233445566778899aabbccddeeff0011223344556677",
        "00000000000000000000000000000000",
        "978d3e17436d6cf9b712aa8efc0221d5",
        "48656c6c6f20576f726c6421",
    ),
    # 32-byte key (AES-256), 20-byte plaintext.
    (
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "101112131415161718191a1b1c1d1e1f",
        "9f3b7504926f8bd36e3118e903a4cd4a55ff1e76f13b3cab78e5bd32df9e9ab9",
        "000102030405060708090a0b0c0d0e0f10111213",
    ),
    # 1-byte plaintext.
    (
        "2b7e151628aed2a6abf7158809cf4f3c",
        "000102030405060708090a0b0c0d0e0f",
        "8107121792da9fa83eed4a29a909a6ff",
        "ff",
    ),
    # Plaintext ending in 0x01 (looks like 1-byte padding — must survive).
    (
        "2b7e151628aed2a6abf7158809cf4f3c",
        "000102030405060708090a0b0c0d0e0f",
        "68d0926f258e792af3840643ea44aed0a3233db3860fb4eb48f44b560a8d85f4",
        "0102030405060708090a0b0c0d0e0f01",
    ),
    # Plaintext ending in 0x02 0x02 (looks like 2-byte padding — must survive).
    (
        "2b7e151628aed2a6abf7158809cf4f3c",
        "000102030405060708090a0b0c0d0e0f",
        "9bbf6253fd23204a910cc39c1d355ce7774e0bf71d6947feea3e52a681ece9f4",
        "0102030405060708090a0b0c0d0e0202",
    ),
    # 32-byte plaintext (two blocks + full padding block).
    (
        "2b7e151628aed2a6abf7158809cf4f3c",
        "000102030405060708090a0b0c0d0e0f",
        "b577ed00e35432951e2f6e82cbe27177ad18f94141d29a35cdadd52e78f673766133241e9afe0c96b449e63a54064565",
        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
    ),
]


@pytest.mark.parametrize("key_hex,iv_hex,ct_hex,plain_hex", VECTORS)
def test_slow_aes_cbc_decrypt_matches_reference(key_hex, iv_hex, ct_hex, plain_hex):
    got = slow_aes_cbc_decrypt(bytes.fromhex(ct_hex), bytes.fromhex(key_hex), bytes.fromhex(iv_hex))
    assert got is not None
    assert got.hex() == plain_hex


def _challenge_html(key_hex, iv_hex, ct_hex):
    return (
        'x slowAES toNumbers("' + key_hex + '") pad '
        'toNumbers("' + iv_hex + '") pad '
        'toNumbers("' + ct_hex + '")'
    )


def test_solve_challenge_end_to_end():
    key_hex, iv_hex, ct_hex, plain_hex = VECTORS[0]
    m = detect_challenge(_challenge_html(key_hex, iv_hex, ct_hex))
    assert m is not None
    assert solve_challenge(m) == plain_hex


def test_solve_challenge_rejects_non_16_byte_plaintext():
    # The 1-byte-plaintext vector decrypts fine but is not a valid cookie.
    key_hex, iv_hex, ct_hex, _plain_hex = VECTORS[4]
    m = detect_challenge(_challenge_html(key_hex, iv_hex, ct_hex))
    assert solve_challenge(m) is None


def test_solve_challenge_rejects_tampered_ciphertext():
    key_hex, iv_hex, ct_hex, plain_hex = VECTORS[0]
    tampered = ("00" if ct_hex[:2] != "00" else "ff") + ct_hex[2:]
    assert tampered != ct_hex
    m = detect_challenge(_challenge_html(key_hex, iv_hex, tampered))
    assert solve_challenge(m) != plain_hex


def test_solve_challenge_rejects_bad_inputs():
    assert slow_aes_cbc_decrypt(b"x" * 16, b"short", b"0" * 16) is None
    assert slow_aes_cbc_decrypt(b"12345", b"0" * 16, b"0" * 16) is None
    assert slow_aes_cbc_decrypt(b"", b"0" * 16, b"0" * 16) is None
    assert slow_aes_cbc_decrypt(b"x" * 16, b"0" * 16, b"short") is None
    assert solve_challenge(None) is None
    assert solve_challenge(re.match(r"(a)(b)(c)", "abc")) is None


def test_solve_with_node_deprecated_wrapper_still_solves():
    key_hex, iv_hex, ct_hex, plain_hex = VECTORS[0]
    m = detect_challenge(_challenge_html(key_hex, iv_hex, ct_hex))
    assert solve_with_node(m, "http://target/") == plain_hex


def test_no_target_code_is_executed():
    import tools.challenge as ch
    import tools.http_client as hc

    assert not hasattr(ch, "subprocess")
    assert not hasattr(hc, "subprocess")
    assert not hasattr(hc, "_get_aes_js")
