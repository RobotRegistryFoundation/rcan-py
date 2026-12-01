"""rcan.hybrid — Dict-level hybrid signing (ML-DSA-65 + Ed25519).

This module provides a dict-in / dict-out contract for RCAN registration
bodies and other wire payloads. It wraps the low-level bytes primitives
in :mod:`rcan.crypto` with the canonical JSON serialization in
:mod:`rcan.encoding`.

Wire format produced by :func:`sign_body`::

    {
        ...body...,
        "pq_signing_pub": "<base64 ML-DSA-65 public key>",
        "pq_kid":         "<first 8 hex of sha256(ml_dsa_pub)>",
        "sig": {
            "ml_dsa":      "<base64 ML-DSA-65 signature>",
            "ed25519":     "<base64 Ed25519 signature>",
            "ed25519_pub": "<base64 Ed25519 public key>",
        },
    }

Both :func:`sign_body` and :func:`verify_body` strip any pre-existing
``sig`` key from the body before canonicalizing. Symmetric stripping
ensures dataclass emitters that materialize ``sig: dict = {}`` placeholder
fields (e.g. ``dataclasses.asdict()`` on a signed-envelope dataclass) round-
trip cleanly.

This shape is wire-compatible with RobotRegistryFoundation's
``functions/v2/*/register.ts`` endpoints.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
from typing import Any

from rcan.crypto import HybridSignature, MlDsaKeyPair, sign_hybrid, verify_hybrid
from rcan.encoding import canonical_json
from rcan.exceptions import RCANSignatureError

__all__ = ["sign_body", "verify_body"]


def _kid_from_pub(ml_dsa_pub: bytes) -> str:
    """First 8 hex chars of sha256(ml_dsa_pub). Stable per-key identifier."""
    return hashlib.sha256(ml_dsa_pub).hexdigest()[:8]


def sign_body(
    keypair: MlDsaKeyPair,
    body: dict[str, Any],
    *,
    ed25519_secret: bytes,
    ed25519_public: bytes,
) -> dict[str, Any]:
    """Sign ``body`` with a hybrid ML-DSA-65 + Ed25519 signature.

    Adds three top-level fields to a copy of ``body``:
    ``pq_signing_pub`` (base64 of ``keypair.public_key_bytes``),
    ``pq_kid`` (first 8 hex of sha256(pq_signing_pub)), and ``sig``
    (dict with ``ml_dsa``, ``ed25519``, ``ed25519_pub``, all base64).

    The signed message is ``canonical_json({**body_without_sig,
    pq_signing_pub, pq_kid})`` — any pre-existing ``sig`` field in
    ``body`` is stripped before canonicalizing, mirroring
    :func:`verify_body`. :func:`verify_body` reconstructs that exact
    byte sequence. Callers may safely pass dataclass-asdict bodies that
    include placeholder ``sig: {}`` fields; the placeholder is ignored.

    Args:
        keypair: ML-DSA-65 keypair. Must have ``_secret_key`` populated.
        body: Wire body to sign. A copy is returned with sig + pq_* added.
            Any pre-existing ``sig`` field is stripped before canonicalizing
            (symmetric with :func:`verify_body`).
        ed25519_secret: 32 bytes, raw Ed25519 private key.
        ed25519_public: 32 bytes, raw Ed25519 public key.

    Returns:
        A new dict.

    Raises:
        RCANSignatureError: If ML-DSA signing fails.
    """
    pq_pub_b64 = base64.b64encode(keypair.public_key_bytes).decode("ascii")
    pq_kid = _kid_from_pub(keypair.public_key_bytes)
    # Strip any pre-existing `sig` field so the signed bytes match the bytes
    # verify_body reconstructs (which always strips `sig`). Without this,
    # callers that pass a body materialized from a dataclass with a `sig: {}`
    # placeholder produce signatures that fail to verify.
    body_clean = {k: v for k, v in body.items() if k != "sig"}
    body_with_ids = {**body_clean, "pq_signing_pub": pq_pub_b64, "pq_kid": pq_kid}
    message = canonical_json(body_with_ids)
    hs = sign_hybrid(keypair, ed25519_secret, message)
    return {
        **body_with_ids,
        "sig": {
            "ml_dsa": base64.b64encode(hs.ml_dsa_sig).decode("ascii"),
            "ed25519": base64.b64encode(hs.ed25519_sig).decode("ascii"),
            "ed25519_pub": base64.b64encode(ed25519_public).decode("ascii"),
        },
    }


def verify_body(
    signed: dict[str, Any],
    pq_signing_pub: bytes,
    *,
    ed25519_pub: bytes | None = None,
) -> bool:
    """Verify a :func:`sign_body` payload.

    Strips the ``sig`` field, checks key binding (``pq_signing_pub`` and
    ``pq_kid`` MUST match the caller-supplied trusted ``pq_signing_pub``, and
    if ``ed25519_pub`` is supplied, ``sig["ed25519_pub"]`` MUST match it),
    canonicalizes the remainder, and hybrid-verifies both signatures.

    Args:
        signed:         Signed dict produced by :func:`sign_body`.
        pq_signing_pub: Trusted raw ML-DSA-65 public key bytes (1952 bytes).
        ed25519_pub:    Optional trusted 32-byte Ed25519 public key. When
                        provided, ``sig["ed25519_pub"]`` must match it.

    Returns:
        ``True`` if both signatures and key bindings verify. ``False`` on any
        verification failure, key mismatch, malformed input, or missing field.
    """
    try:
        sig = signed.get("sig")
        if not sig or not isinstance(sig, dict):
            return False
        for k in ("ml_dsa", "ed25519", "ed25519_pub"):
            if k not in sig or not isinstance(sig[k], str) or not sig[k]:
                return False
        embedded_pq_pub_b64 = signed.get("pq_signing_pub")
        if not isinstance(embedded_pq_pub_b64, str) or not embedded_pq_pub_b64:
            return False

        # Bind embedded pq_signing_pub and pq_kid to caller's trusted pq_signing_pub
        embedded_pq_pub = base64.b64decode(embedded_pq_pub_b64, validate=True)
        if not hmac.compare_digest(embedded_pq_pub, pq_signing_pub):
            return False
        expected_kid = _kid_from_pub(pq_signing_pub)
        embedded_kid = signed.get("pq_kid")
        if embedded_kid is not None and embedded_kid != expected_kid:
            return False

        # Validate embedded Ed25519 public key and bind if caller provided trusted key
        embedded_ed_pub = base64.b64decode(sig["ed25519_pub"], validate=True)
        if len(embedded_ed_pub) != 32:
            return False
        if ed25519_pub is not None:
            if len(ed25519_pub) != 32 or not hmac.compare_digest(
                embedded_ed_pub, ed25519_pub
            ):
                return False
            verified_ed_pub = ed25519_pub
        else:
            verified_ed_pub = embedded_ed_pub

        rest = {k: v for k, v in signed.items() if k != "sig"}
        message = canonical_json(rest)
        verify_hybrid(
            ml_dsa_public_key_bytes=pq_signing_pub,
            ed25519_public_key_bytes=verified_ed_pub,
            message=message,
            hybrid_sig=HybridSignature(
                ml_dsa_sig=base64.b64decode(sig["ml_dsa"], validate=True),
                ed25519_sig=base64.b64decode(sig["ed25519"], validate=True),
                kid=expected_kid,
            ),
        )
        return True
    except (RCANSignatureError, KeyError, ValueError, binascii.Error, TypeError):
        return False
