"""Cryptographic primitives for dotseal.

Symmetric scheme (default)
--------------------------
* Cipher:        AES-256-GCM (AEAD) via ``cryptography.hazmat``.
* Master key:    32 random bytes, stored/transported as standard base64 text.
* Per value:     a fresh random 12-byte nonce is generated for every value.
* Wire format:   ``ENC[AES_GCM,data:<base64(nonce || ciphertext || tag)>]``
* AAD:           the variable *name* is bound as Additional Authenticated Data.
                 This means a ciphertext for ``ADMIN_TOKEN`` will not decrypt if
                 it is moved onto ``GUEST_TOKEN`` in the file -- it prevents
                 value-swapping tampering, not just bit-flipping.

Asymmetric scheme (multi-recipient, opt-in)
-------------------------------------------
* Envelope:      a random 32-byte *data key* (DEK) encrypts the values exactly
                 like the symmetric path. The DEK itself is then *wrapped*
                 once per recipient.
* Wrapping:      HPKE (RFC 9180) with the post-quantum hybrid KEM
                 ML-KEM-768 + X25519 (X-Wing), HKDF-SHA256 and AES-256-GCM.
                 An attacker has to break both halves of the KEM.
* Keys:          the public key (``dsk-pq-pub-...``) is safe to commit/share;
                 the private key (``dsk-pq-prv-...``) stays secret. No secret
                 is ever transported between developers.
* Legacy:        files written with X25519-only wrapping (``dsk-pub-...`` /
                 ``dsk-prv-...`` keys) can still be decrypted, but nothing
                 new is wrapped that way.

Nothing here shells out to external binaries (age/gpg/openssl/sops). It is pure
Python on top of the ``cryptography`` package.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import hashlib
import os
from collections.abc import Generator

from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, hpke
from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM768PrivateKey,
    MLKEM768PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .exceptions import (
    DecryptionError,
    DotsealError,
    EncryptionError,
    InvalidMasterKeyError,
    InvalidRecipientKeyError,
)

# --- Format constants -------------------------------------------------------

ALGORITHM = "AES_GCM"
ALGORITHM_ASYM = "AES_GCM+MLKEM768X25519"
ALGORITHM_ASYM_LEGACY = "AES_GCM+X25519"
KEY_SIZE = 32  # AES-256 (and the X25519 key/DEK size)
_MLKEM_SEED_SIZE = 64
_MLKEM_PUBLIC_SIZE = 1184
NONCE_SIZE = 12  # 96-bit nonce recommended for GCM

ENC_PREFIX = f"ENC[{ALGORITHM},data:"
ENC_SUFFIX = "]"

# Human-recognizable prefixes so a key's role is obvious at a glance and the two
# halves of a pair can never be confused for one another.
PUBKEY_PREFIX = "dsk-pq-pub-"
PRIVKEY_PREFIX = "dsk-pq-prv-"
LEGACY_PUBKEY_PREFIX = "dsk-pub-"
LEGACY_PRIVKEY_PREFIX = "dsk-prv-"

# Domain separation strings so a public fingerprint can never be confused with
# any other hash of the key material.
_FINGERPRINT_DOMAIN = b"dotseal/key-fingerprint/v1"
_RECIPIENT_FP_DOMAIN = b"dotseal/recipient-fingerprint/v1"
_LEGACY_DEK_WRAP_INFO = b"dotseal/dek-wrap/v1"
_DEK_WRAP_INFO = b"dotseal/dek-wrap/v3"

_HPKE_SUITE = hpke.Suite(
    hpke.KEM.MLKEM768_X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM
)


# --- Helpers ----------------------------------------------------------------


def _zero(buf: bytearray) -> None:
    """Best-effort overwrite of a mutable byte buffer.

    Python cannot guarantee secrets are erased from memory (immutable ``bytes``/
    ``str`` and GC copies make this impossible in the general case), but for the
    mutable buffers we control we overwrite them promptly to shrink the window.
    """
    for i in range(len(buf)):
        buf[i] = 0


# --- Key management ---------------------------------------------------------


def generate_master_key() -> str:
    """Generate a new cryptographically secure master key (base64 text)."""
    return base64.b64encode(os.urandom(KEY_SIZE)).decode("ascii")


def load_key_bytes(master_key: str) -> bytes:
    """Decode and validate a base64-encoded master key string into raw bytes.

    Raises:
        InvalidMasterKeyError: if the key is not valid base64 or has the wrong
            length for AES-256.
    """
    if not isinstance(master_key, str):
        raise InvalidMasterKeyError("Master key must be a string.")
    cleaned = master_key.strip()
    if not cleaned:
        raise InvalidMasterKeyError("Master key is empty.")
    try:
        raw = base64.b64decode(cleaned, validate=True)
        if base64.b64encode(raw).decode("ascii") != cleaned:
            raise binascii.Error("non-canonical encoding")
    except (binascii.Error, ValueError) as exc:
        raise InvalidMasterKeyError(
            "Master key is not valid base64. It must be a base64-encoded "
            "32-byte key as produced by `dotseal init`."
        ) from exc
    if len(raw) != KEY_SIZE:
        raise InvalidMasterKeyError(
            f"Master key must decode to {KEY_SIZE} bytes (got {len(raw)}). "
            "Did you copy the whole key?"
        )
    return raw


def key_fingerprint(key_bytes: bytes) -> str:
    """Return a short, non-reversible fingerprint of a key (16 hex chars).

    This is safe to store in the encrypted file: it lets us detect a wrong key
    up front without revealing key material.
    """
    digest = hashlib.sha256(_FINGERPRINT_DOMAIN + key_bytes).digest()
    return digest[:8].hex()


# --- Value encryption / decryption ------------------------------------------


def is_encrypted_value(value: str) -> bool:
    """Return True if ``value`` is a well-formed ENC[...] token."""
    return value.startswith(ENC_PREFIX) and value.endswith(ENC_SUFFIX)


def encrypt_value(key_bytes: bytes, plaintext: str, *, aad: str) -> str:
    """Encrypt a single value, returning the ``ENC[...]`` wire token.

    Args:
        key_bytes: raw 32-byte AES key.
        plaintext: the cleartext value to protect.
        aad: additional authenticated data (the variable name) bound to the
            ciphertext. Must be supplied identically at decryption time.
    """
    aesgcm = AESGCM(key_bytes)
    nonce = os.urandom(NONCE_SIZE)
    pt = bytearray(plaintext.encode("utf-8"))
    try:
        ciphertext = aesgcm.encrypt(nonce, bytes(pt), aad.encode("utf-8"))
    except Exception as exc:  # pragma: no cover - defensive
        raise EncryptionError(f"Failed to encrypt value: {exc}") from exc
    finally:
        _zero(pt)
    payload = base64.b64encode(nonce + ciphertext).decode("ascii")
    return f"{ENC_PREFIX}{payload}{ENC_SUFFIX}"


def decrypt_value(key_bytes: bytes, token: str, *, aad: str) -> str:
    """Decrypt an ``ENC[...]`` token back into the cleartext value.

    Raises:
        DecryptionError: if the token is malformed, the key is wrong, the AAD
            (variable name) does not match, or the ciphertext was tampered with.
    """
    if not is_encrypted_value(token):
        raise DecryptionError("Value is not a recognized ENC[AES_GCM,...] token.")
    payload_b64 = token[len(ENC_PREFIX) : -len(ENC_SUFFIX)]
    try:
        blob = base64.b64decode(payload_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise DecryptionError("Corrupted data: payload is not valid base64.") from exc
    if len(blob) <= NONCE_SIZE:
        raise DecryptionError("Corrupted data: ciphertext is too short.")
    nonce, ciphertext = blob[:NONCE_SIZE], blob[NONCE_SIZE:]
    aesgcm = AESGCM(key_bytes)
    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext, aad.encode("utf-8"))
    except InvalidTag as exc:
        raise DecryptionError(
            "Could not decrypt value: wrong key, corrupted data, or the value "
            "was moved to a different variable name (each ciphertext is bound "
            "to its variable name)."
        ) from exc
    return plaintext.decode("utf-8")


# --- Asymmetric recipient keys ----------------------------------------------


@contextlib.contextmanager
def _mlkem_backend() -> Generator[None, None, None]:
    """Report a ``cryptography`` build without ML-KEM as a ``DotsealError``."""
    try:
        yield
    except UnsupportedAlgorithm as exc:
        raise DotsealError(
            f"{exc} Install a `cryptography` build with ML-KEM (the PyPI wheels)."
        ) from exc


def generate_recipient_keypair() -> tuple[str, str]:
    """Generate a fresh ML-KEM-768 + X25519 recipient key pair.

    Returns:
        ``(private_key, public_key)`` as ``dsk-pq-prv-...`` / ``dsk-pq-pub-...``
        base64 strings. The public key is safe to share/commit; the private key
        must be kept secret.
    """
    with _mlkem_backend():
        mlkem = MLKEM768PrivateKey.generate()
    x25519 = X25519PrivateKey.generate()
    priv_raw = mlkem.private_bytes_raw() + x25519.private_bytes_raw()
    private = PRIVKEY_PREFIX + base64.b64encode(priv_raw).decode("ascii")
    return private, public_key_str_from_private(private)


def _decode_key_body(value: str, prefix: str, size: int, role: str) -> bytes:
    if not isinstance(value, str):
        raise InvalidRecipientKeyError(f"{role} key must be a string.")
    cleaned = value.strip()
    if not cleaned.startswith(prefix):
        raise InvalidRecipientKeyError(
            f"{role} key must start with {prefix!r}. "
            "Did you mix up the public and private halves?"
        )
    try:
        raw = base64.b64decode(cleaned[len(prefix) :], validate=True)
    except (binascii.Error, ValueError) as exc:
        raise InvalidRecipientKeyError(f"{role} key is not valid base64.") from exc
    if len(raw) != size:
        raise InvalidRecipientKeyError(
            f"{role} key must decode to {size} bytes (got {len(raw)})."
        )
    return raw


def is_public_key(value: str) -> bool:
    """True if ``value`` looks like a recipient public key (current or legacy)."""
    return value.strip().startswith((PUBKEY_PREFIX, LEGACY_PUBKEY_PREFIX))


def _is_legacy_public_key(value: str) -> bool:
    return isinstance(value, str) and value.strip().startswith(LEGACY_PUBKEY_PREFIX)


def is_legacy_private_key(value: str) -> bool:
    return isinstance(value, str) and value.strip().startswith(LEGACY_PRIVKEY_PREFIX)


def _public_key_bytes(value: str) -> bytes:
    """Raw bytes of a public key of either kind."""
    if _is_legacy_public_key(value):
        return _decode_key_body(value, LEGACY_PUBKEY_PREFIX, KEY_SIZE, "Public")
    return _decode_key_body(
        value, PUBKEY_PREFIX, _MLKEM_PUBLIC_SIZE + KEY_SIZE, "Public"
    )


def load_recipient_public_key(value: str) -> hpke.MLKEM768X25519PublicKey:
    """Parse a ``dsk-pq-pub-...`` string into a hybrid public key object."""
    if _is_legacy_public_key(value):
        raise InvalidRecipientKeyError(
            f"{LEGACY_PUBKEY_PREFIX}... is a legacy X25519 key, which is not "
            "post-quantum safe. Its owner needs a new key from `dotseal keygen`."
        )
    raw = _public_key_bytes(value)
    try:
        with _mlkem_backend():
            x25519 = X25519PublicKey.from_public_bytes(raw[_MLKEM_PUBLIC_SIZE:])
            # A low-order point only fails at exchange time; fail here instead.
            X25519PrivateKey.generate().exchange(x25519)
            return hpke.MLKEM768X25519PublicKey(
                MLKEM768PublicKey.from_public_bytes(raw[:_MLKEM_PUBLIC_SIZE]), x25519
            )
    except ValueError as exc:
        raise InvalidRecipientKeyError("Public key is not a valid key.") from exc


def _load_private_parts(value: str) -> tuple[MLKEM768PrivateKey, X25519PrivateKey]:
    raw = _decode_key_body(
        value, PRIVKEY_PREFIX, _MLKEM_SEED_SIZE + KEY_SIZE, "Private"
    )
    with _mlkem_backend():
        mlkem = MLKEM768PrivateKey.from_seed_bytes(raw[:_MLKEM_SEED_SIZE])
    return mlkem, X25519PrivateKey.from_private_bytes(raw[_MLKEM_SEED_SIZE:])


def _load_legacy_private_key(value: str) -> X25519PrivateKey:
    raw = _decode_key_body(value, LEGACY_PRIVKEY_PREFIX, KEY_SIZE, "Private")
    return X25519PrivateKey.from_private_bytes(raw)


def public_key_str_from_private(value: str) -> str:
    """Derive the public key string that matches a private key string."""
    if is_legacy_private_key(value):
        prefix = LEGACY_PUBKEY_PREFIX
        raw = _load_legacy_private_key(value).public_key().public_bytes_raw()
    else:
        prefix = PUBKEY_PREFIX
        mlkem, x25519 = _load_private_parts(value)
        raw = (
            mlkem.public_key().public_bytes_raw()
            + x25519.public_key().public_bytes_raw()
        )
    return prefix + base64.b64encode(raw).decode("ascii")


def recipient_fingerprint(public_key: str) -> str:
    """Return a short, non-reversible fingerprint of a recipient public key.

    Used to label recipient slots in the file so the right wrapped DEK can be
    located quickly without trial-decrypting every slot.
    """
    raw = _public_key_bytes(public_key)
    digest = hashlib.sha256(_RECIPIENT_FP_DOMAIN + raw).digest()
    return digest[:8].hex()


# --- DEK (data key) envelope ------------------------------------------------


def generate_data_key() -> bytes:
    """Generate a fresh random 32-byte data key (DEK) for one file."""
    return os.urandom(KEY_SIZE)


def wrap_dek(public_key: str, dek: bytes) -> str:
    """Wrap ``dek`` for a single recipient.

    Returns:
        base64 of the HPKE output (KEM encapsulation followed by the sealed DEK).
    """
    recipient = load_recipient_public_key(public_key)
    try:
        wrapped = _HPKE_SUITE.encrypt(dek, recipient, info=_DEK_WRAP_INFO)
    except Exception as exc:  # pragma: no cover - defensive
        raise EncryptionError(f"Failed to wrap data key: {exc}") from exc
    return base64.b64encode(wrapped).decode("ascii")


def unwrap_dek(
    private_key: str, wrapped_dek_b64: str, ephemeral_public_b64: str | None = None
) -> bytes:
    """Recover a DEK from one recipient slot. Raises ``DecryptionError`` on miss.

    ``ephemeral_public_b64`` is only present in legacy X25519 slots.

    A ``DecryptionError`` here simply means this slot was not wrapped for the
    supplied private key (or the data is corrupt); callers may try other slots.
    """
    legacy_slot = ephemeral_public_b64 is not None
    if legacy_slot != is_legacy_private_key(private_key):
        raise DecryptionError("Private key and recipient slot are of different types.")
    try:
        blob = base64.b64decode(wrapped_dek_b64, validate=True)
        ephem_pub_raw = base64.b64decode(ephemeral_public_b64 or "", validate=True)
    except (binascii.Error, ValueError) as exc:
        raise DecryptionError("Corrupted recipient slot: invalid base64.") from exc
    try:
        if legacy_slot:
            return _unwrap_legacy(private_key, ephem_pub_raw, blob)
        key = hpke.MLKEM768X25519PrivateKey(*_load_private_parts(private_key))
        return _HPKE_SUITE.decrypt(blob, key, info=_DEK_WRAP_INFO)
    except (InvalidTag, ValueError) as exc:
        raise DecryptionError(
            "This private key cannot unwrap this recipient slot."
        ) from exc


def _unwrap_legacy(private_key: str, ephem_pub_raw: bytes, blob: bytes) -> bytes:
    """X25519 ECDH -> HKDF-SHA256 -> AES-256-GCM, salted with both public keys."""
    private = _load_legacy_private_key(private_key)
    shared = private.exchange(X25519PublicKey.from_public_bytes(ephem_pub_raw))
    wrap_key = HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=ephem_pub_raw + private.public_key().public_bytes_raw(),
        info=_LEGACY_DEK_WRAP_INFO,
    ).derive(shared)
    return AESGCM(wrap_key).decrypt(blob[:NONCE_SIZE], blob[NONCE_SIZE:], None)
