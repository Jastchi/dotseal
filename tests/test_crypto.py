import base64

import pytest

from dotseal import crypto
from dotseal.exceptions import (
    DecryptionError,
    InvalidMasterKeyError,
    InvalidRecipientKeyError,
)


def test_generate_master_key_is_32_bytes_base64():
    key = crypto.generate_master_key()
    raw = base64.b64decode(key, validate=True)
    assert len(raw) == crypto.KEY_SIZE


def test_load_key_bytes_roundtrip():
    key = crypto.generate_master_key()
    assert crypto.load_key_bytes(key) == base64.b64decode(key)


@pytest.mark.parametrize(
    "bad", ["", "   ", "not-base64!!!", base64.b64encode(b"short").decode()]
)
def test_load_key_bytes_rejects_invalid(bad):
    with pytest.raises(InvalidMasterKeyError):
        crypto.load_key_bytes(bad)


def test_load_key_bytes_rejects_non_canonical_base64():
    canonical = crypto.generate_master_key()
    with pytest.raises(InvalidMasterKeyError):
        crypto.load_key_bytes(canonical.rstrip("="))


def test_load_key_bytes_rejects_reencoding_mismatch(monkeypatch):
    """Decoded bytes must round-trip to the exact canonical base64 string."""
    raw = base64.b64decode(crypto.generate_master_key())
    cleaned = base64.b64encode(raw).decode("ascii")
    real_b64encode = base64.b64encode

    def fake_b64encode(data):
        if data == raw:
            return b"NOT-CANONICAL"
        return real_b64encode(data)

    monkeypatch.setattr(base64, "b64encode", fake_b64encode)
    with pytest.raises(InvalidMasterKeyError):
        crypto.load_key_bytes(cleaned)


def test_fingerprint_is_stable_and_short():
    raw = base64.b64decode(crypto.generate_master_key())
    fp1 = crypto.key_fingerprint(raw)
    fp2 = crypto.key_fingerprint(raw)
    assert fp1 == fp2
    assert len(fp1) == 16
    # different key -> different fingerprint (overwhelmingly likely)
    other = base64.b64decode(crypto.generate_master_key())
    assert crypto.key_fingerprint(other) != fp1


def test_encrypt_decrypt_roundtrip():
    key = crypto.load_key_bytes(crypto.generate_master_key())
    token = crypto.encrypt_value(key, "postgres://u:p@h/db", aad="DATABASE_URL")
    assert token.startswith("ENC[AES_GCM,data:") and token.endswith("]")
    assert crypto.decrypt_value(key, token, aad="DATABASE_URL") == "postgres://u:p@h/db"


def test_encrypt_is_nondeterministic():
    key = crypto.load_key_bytes(crypto.generate_master_key())
    a = crypto.encrypt_value(key, "same", aad="K")
    b = crypto.encrypt_value(key, "same", aad="K")
    assert a != b  # fresh nonce each time


def test_wrong_key_fails_cleanly():
    k1 = crypto.load_key_bytes(crypto.generate_master_key())
    k2 = crypto.load_key_bytes(crypto.generate_master_key())
    token = crypto.encrypt_value(k1, "secret", aad="K")
    with pytest.raises(DecryptionError):
        crypto.decrypt_value(k2, token, aad="K")


def test_aad_mismatch_fails():
    """A ciphertext for one key name must not decrypt under another (no swapping)."""
    key = crypto.load_key_bytes(crypto.generate_master_key())
    token = crypto.encrypt_value(key, "secret", aad="ADMIN_TOKEN")
    with pytest.raises(DecryptionError, match="variable name"):
        crypto.decrypt_value(key, token, aad="GUEST_TOKEN")


def test_tampered_ciphertext_fails():
    key = crypto.load_key_bytes(crypto.generate_master_key())
    token = crypto.encrypt_value(key, "secret", aad="K")
    # flip a character inside the payload
    payload = token[len(crypto.ENC_PREFIX) : -1]
    flipped = ("A" if payload[0] != "A" else "B") + payload[1:]
    tampered = f"{crypto.ENC_PREFIX}{flipped}]"
    with pytest.raises(DecryptionError):
        crypto.decrypt_value(key, tampered, aad="K")


@pytest.mark.parametrize(
    "value", ["", "!!@#$%=", "héllo wörld", "a" * 5000, "line1\nline2"]
)
def test_roundtrip_edge_values(value):
    key = crypto.load_key_bytes(crypto.generate_master_key())
    token = crypto.encrypt_value(key, value, aad="K")
    assert crypto.decrypt_value(key, token, aad="K") == value


# --- Asymmetric (recipient) primitives -------------------------------


def test_generate_recipient_keypair_format():
    priv, pub = crypto.generate_recipient_keypair()
    assert priv.startswith(crypto.PRIVKEY_PREFIX)
    assert pub.startswith(crypto.PUBKEY_PREFIX)
    # both halves decode to 32 raw bytes
    assert len(base64.b64decode(priv[len(crypto.PRIVKEY_PREFIX) :])) == 96
    assert len(base64.b64decode(pub[len(crypto.PUBKEY_PREFIX) :])) == 1216


def test_public_key_str_from_private_matches_generated():
    priv, pub = crypto.generate_recipient_keypair()
    assert crypto.public_key_str_from_private(priv) == pub


def test_recipient_keys_reject_swapped_halves():
    priv, pub = crypto.generate_recipient_keypair()
    with pytest.raises(InvalidRecipientKeyError):
        crypto.load_recipient_public_key(priv)  # private given where public expected
    with pytest.raises(InvalidRecipientKeyError):
        crypto.public_key_str_from_private(pub)


@pytest.mark.parametrize("bad", ["", "   ", "dsk-pq-pub-not-base64!!!", "no-prefix"])
def test_load_recipient_public_rejects_invalid(bad):
    with pytest.raises(InvalidRecipientKeyError):
        crypto.load_recipient_public_key(bad)


def test_recipient_fingerprint_stable_and_distinct():
    _, pub1 = crypto.generate_recipient_keypair()
    _, pub2 = crypto.generate_recipient_keypair()
    assert crypto.recipient_fingerprint(pub1) == crypto.recipient_fingerprint(pub1)
    assert len(crypto.recipient_fingerprint(pub1)) == 16
    assert crypto.recipient_fingerprint(pub1) != crypto.recipient_fingerprint(pub2)


def test_wrap_unwrap_dek_roundtrip():
    priv, pub = crypto.generate_recipient_keypair()
    dek = crypto.generate_data_key()
    assert crypto.unwrap_dek(priv, crypto.wrap_dek(pub, dek)) == dek


def test_wrap_is_nondeterministic():
    _, pub = crypto.generate_recipient_keypair()
    dek = crypto.generate_data_key()
    assert crypto.wrap_dek(pub, dek) != crypto.wrap_dek(pub, dek)


def test_unwrap_with_wrong_key_fails():
    _, pub = crypto.generate_recipient_keypair()
    other_priv, _ = crypto.generate_recipient_keypair()
    wrapped = crypto.wrap_dek(pub, crypto.generate_data_key())
    with pytest.raises(DecryptionError):
        crypto.unwrap_dek(other_priv, wrapped)


def test_load_key_bytes_rejects_non_string():
    from typing import Any

    bad: Any = 12345
    with pytest.raises(InvalidMasterKeyError):
        crypto.load_key_bytes(bad)


def test_load_recipient_public_rejects_non_string():
    from typing import Any

    bad: Any = 42
    with pytest.raises(InvalidRecipientKeyError):
        crypto.load_recipient_public_key(bad)


def test_load_recipient_public_rejects_wrong_length():
    import base64

    short = crypto.PUBKEY_PREFIX + base64.b64encode(b"tooshort").decode()
    with pytest.raises(InvalidRecipientKeyError):
        crypto.load_recipient_public_key(short)


def test_decrypt_value_rejects_non_enc_token():
    key = crypto.load_key_bytes(crypto.generate_master_key())
    with pytest.raises(DecryptionError):
        crypto.decrypt_value(key, "plain-value", aad="K")


def test_decrypt_value_rejects_invalid_base64_payload():
    key = crypto.load_key_bytes(crypto.generate_master_key())
    bad = f"{crypto.ENC_PREFIX}not!valid!base64!!!{crypto.ENC_SUFFIX}"
    with pytest.raises(DecryptionError):
        crypto.decrypt_value(key, bad, aad="K")


def test_decrypt_value_rejects_too_short_blob():
    key = crypto.load_key_bytes(crypto.generate_master_key())
    import base64

    short = base64.b64encode(b"tooshort").decode()
    bad = f"{crypto.ENC_PREFIX}{short}{crypto.ENC_SUFFIX}"
    with pytest.raises(DecryptionError):
        crypto.decrypt_value(key, bad, aad="K")


def test_unwrap_dek_rejects_invalid_base64():
    priv, _ = crypto.generate_recipient_keypair()
    with pytest.raises(DecryptionError, match="invalid base64"):
        crypto.unwrap_dek(priv, "not!base64")


def test_unwrap_dek_rejects_mismatched_slot_type():
    priv, pub = crypto.generate_recipient_keypair()
    wrapped = crypto.wrap_dek(pub, crypto.generate_data_key())
    with pytest.raises(DecryptionError, match="different types"):
        crypto.unwrap_dek(priv, wrapped, "AAAA")
