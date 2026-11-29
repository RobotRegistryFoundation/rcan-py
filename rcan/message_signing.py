"""rcan.message_signing — RCAN message signing v1.

Normative text: rcan-spec ``spec/message-signing-v1.md``; vectors:
``fixtures/message-signing-v1.json`` (copied to ``tests/fixtures/``).

The signing input is the RCAN canonical JSON of the message object exactly
as transmitted, with the ``sig`` member removed and nothing else. Every other
member is covered, including ones this SDK does not know about, so there is
no list of signed fields to keep in step with other SDKs.

A signed message carries:

- ``pq_kid``: first 8 lowercase hex of SHA-256 over the raw ML-DSA-65 public key;
- ``sig``: ``{"ml_dsa", "ed25519", "ed25519_pub"}``, all base64 (padded).

``pq_signing_pub`` is optional: receivers normally resolve the key by
``pq_kid``. When present it must equal the key the receiver resolved.

Verify the object you *received* (the parsed JSON), before mapping it into a
model class. Re-serializing a model first can rename, drop or default members
and break the signature.

This is the same construction as :func:`rcan.hybrid.sign_body`, minus the
mandatory embedded public key.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
from typing import Any

from rcan.crypto import HybridSignature, MlDsaKeyPair, sign_hybrid, verify_hybrid
from rcan.encoding import canonical_json
from rcan.exceptions import RCANSignatureError

__all__ = [
    "message_signing_input",
    "pq_kid_for",
    "sign_message_v1",
    "verify_message_v1",
]

_SIG_FIELDS = ("ml_dsa", "ed25519", "ed25519_pub")


def pq_kid_for(ml_dsa_public_key: bytes) -> str:
    """First 8 lowercase hex characters of SHA-256 over the raw public key."""
    return hashlib.sha256(ml_dsa_public_key).hexdigest()[:8]


def _as_wire_dict(message: Any) -> dict[str, Any]:
    if isinstance(message, dict):
        return dict(message)
    to_dict = getattr(message, "to_dict", None)
    if callable(to_dict):
        return to_dict()
    raise TypeError("message must be a dict or have to_dict()")


def message_signing_input(message: dict[str, Any]) -> bytes:
    """The bytes both signature halves cover: canonical JSON minus ``sig``."""
    return canonical_json({k: v for k, v in message.items() if k != "sig"})


def sign_message_v1(
    message: Any,
    keypair: MlDsaKeyPair,
    *,
    ed25519_secret: bytes,
    ed25519_public: bytes,
    include_public_key: bool = False,
) -> dict[str, Any]:
    """Sign a message under message-signing v1 and return the signed wire dict.

    ``message`` is the wire object (a dict) or anything with ``to_dict()``.
    Send the returned dict as is: any change to it, including renaming or
    re-defaulting members, breaks the signature.

    Args:
        message: The message to sign. A pre-existing ``sig`` is replaced.
        keypair: ML-DSA-65 keypair with its secret key.
        ed25519_secret: 32-byte raw Ed25519 private key.
        ed25519_public: 32-byte raw Ed25519 public key.
        include_public_key: Also embed ``pq_signing_pub`` (about 2.6 KB).
    """
    body = {k: v for k, v in _as_wire_dict(message).items() if k != "sig"}
    pub = keypair.public_key_bytes
    body["pq_kid"] = pq_kid_for(pub)
    if include_public_key:
        body["pq_signing_pub"] = base64.b64encode(pub).decode("ascii")
    hs = sign_hybrid(keypair, ed25519_secret, message_signing_input(body))
    return {
        **body,
        "sig": {
            "ml_dsa": base64.b64encode(hs.ml_dsa_sig).decode("ascii"),
            "ed25519": base64.b64encode(hs.ed25519_sig).decode("ascii"),
            "ed25519_pub": base64.b64encode(ed25519_public).decode("ascii"),
        },
    }


def verify_message_v1(
    message: dict[str, Any],
    ml_dsa_public_key: bytes,
    *,
    expected_ed25519_public: bytes | None = None,
) -> bool:
    """Verify a message-signing v1 signature. Returns ``False`` on any failure.

    Args:
        message: The parsed wire object as received.
        ml_dsa_public_key: The signer's ML-DSA-65 public key, resolved by
            ``message["pq_kid"]`` (RRF ``/v2/keys/{pq_kid}`` or a trust store).
        expected_ed25519_public: The signer's Ed25519 key on record, if known.
            When given, ``sig.ed25519_pub`` must equal it.
    """
    try:
        if not isinstance(message, dict):
            return False
        sig = message.get("sig")
        if not isinstance(sig, dict) or not all(
            isinstance(sig.get(k), str) for k in _SIG_FIELDS
        ):
            return False
        if message.get("pq_kid") != pq_kid_for(ml_dsa_public_key):
            return False
        embedded = message.get("pq_signing_pub")
        if embedded is not None and (
            not isinstance(embedded, str)
            or base64.b64decode(embedded) != ml_dsa_public_key
        ):
            return False
        ed_pub = base64.b64decode(sig["ed25519_pub"])
        if expected_ed25519_public is not None and ed_pub != expected_ed25519_public:
            return False
        verify_hybrid(
            ml_dsa_public_key_bytes=ml_dsa_public_key,
            ed25519_public_key_bytes=ed_pub,
            message=message_signing_input(message),
            hybrid_sig=HybridSignature(
                ml_dsa_sig=base64.b64decode(sig["ml_dsa"]),
                ed25519_sig=base64.b64decode(sig["ed25519"]),
                kid=message["pq_kid"],
            ),
        )
        return True
    except (RCANSignatureError, KeyError, ValueError, TypeError, binascii.Error):
        return False
