"""slowAES anti-bot challenge solver — pure-Python implementation.

Security note (fixes audit finding H-1): this module used to download the
target's ``aes.js`` and execute it locally with ``node``. A malicious (or
compromised) target could therefore get arbitrary code execution on the
operator's machine, and the substring blacklist in front of it was
bypassable with string concatenation / computed property access.
The solver now performs the exact same AES-CBC decryption natively in
Python with the ``cryptography`` library (already a declared dependency)
and never downloads, caches, or executes target-supplied code.

The decryption semantics mirror the reference slowAES library
(``slowAES.decrypt(data, 2 /* CBC */, key, iv)``):
standard AES-CBC block decryption followed by slowAES' lenient PKCS#7-style
unpadding (``unpadBytesOut``). Verified against the reference implementation
with vectors generated from it (see ``tests/test_challenge.py``), including
the NIST SP 800-38A AES-128-CBC test vector.
"""

import re

from tools.log_utils import get_logger

logger = get_logger("challenge")

_CHALLENGE_PATTERN = None

_HEX_CHARS = set("0123456789abcdef")


def detect_challenge(html: str):
    global _CHALLENGE_PATTERN
    if _CHALLENGE_PATTERN is None:
        _CHALLENGE_PATTERN = re.compile(
            r'toNumbers\("([a-f0-9]+)"\).*?toNumbers\("([a-f0-9]+)"\).*?toNumbers\("([a-f0-9]+)"\)',
            re.DOTALL,
        )
    return _CHALLENGE_PATTERN.search(html[:2000])


def _slowaes_unpad(data: bytearray) -> None:
    """Port of slowAES ``unpadBytesOut`` (lenient PKCS#7-style unpadding).

    Looks at the last up-to-16 bytes: if the last byte value is N (1..16)
    and the last N bytes are all N, those N bytes are stripped. Anything
    else (last byte > 16, or a mismatching byte before N equal bytes are
    seen) leaves the data untouched.
    """
    pad_count = 0
    pad_byte = -1
    block_size = 16
    i = len(data) - 1
    while i >= len(data) - 1 - block_size:
        if i < 0:
            break
        b = data[i]
        if b <= block_size:
            if pad_byte == -1:
                pad_byte = b
            if b != pad_byte:
                pad_count = 0
                break
            pad_count += 1
        else:
            break
        if pad_count == pad_byte:
            break
        i -= 1
    if pad_count > 0:
        del data[len(data) - pad_count :]


def slow_aes_cbc_decrypt(ciphertext: bytes, key: bytes, iv: bytes):
    """Decrypt slowAES CBC ciphertext (``slowAES.decrypt(ct, 2, key, iv)``).

    Returns the unpadded plaintext bytes, or ``None`` for invalid inputs
    (wrong key/IV length, ciphertext not a non-empty multiple of 16 bytes,
    or a decryption failure). Never executes any code.
    """
    if len(iv) != 16 or len(key) not in (16, 24, 32):
        return None
    if not ciphertext or len(ciphertext) % 16:
        return None
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
        plain = bytearray(decryptor.update(ciphertext) + decryptor.finalize())
    except Exception:
        return None
    _slowaes_unpad(plain)
    return bytes(plain)


def solve_challenge(match):
    """Solve a detected slowAES challenge without executing target code.

    ``match`` is a regex match with three hex groups (key, IV, ciphertext),
    as produced by :func:`detect_challenge`. Returns the 32-hex-char cookie
    value, or ``None`` when the challenge cannot be solved.
    """
    try:
        key = bytes.fromhex(match.group(1))
        iv = bytes.fromhex(match.group(2))
        ciphertext = bytes.fromhex(match.group(3))
    except (ValueError, IndexError, AttributeError):
        return None
    plain = slow_aes_cbc_decrypt(ciphertext, key, iv)
    if plain is None or len(plain) != 16:
        return None
    val = plain.hex()
    if len(val) == 32 and all(ch in _HEX_CHARS for ch in val):
        return val
    return None


def solve_with_node(match, base_url=None):
    """Deprecated compatibility wrapper for :func:`solve_challenge`.

    Kept so existing callers keep working. It no longer downloads the
    target's ``aes.js`` and no longer spawns ``node`` — the challenge is
    solved natively in Python (see module docstring). ``base_url`` is
    accepted but ignored.
    """
    logger.debug("solve_with_node is deprecated; solving challenge natively")
    return solve_challenge(match)
