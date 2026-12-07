"""verify_bundle and the pqc-hybrid-v1 rule: both halves must verify.

rcan-spec docs/crypto/pqc-profile.md: "Both signature halves are REQUIRED;
a message carrying only one half MUST be rejected." These tests sign with a
real ML-DSA-65 key through rcan.crypto, whichever backend the ``[pq]`` extra
installs, and skip if none is installed.
"""

from __future__ import annotations

import base64
import json

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from rcan.audit_bundle import (
    Artifact,
    AuditBundle,
    Signature,
    VerifyMode,
    canonical_json,
    verify_bundle,
)
from rcan.crypto import generate_ml_dsa_keypair, sign_ml_dsa
from rcan.message_signing import pq_kid_for

# One ML-DSA keygen per module: the pure-Python backend is slow.
try:
    _ML = generate_ml_dsa_keypair()
    _ML_OTHER = generate_ml_dsa_keypair()
except ImportError:  # pragma: no cover
    pytest.skip("no ML-DSA-65 backend installed (rcan[pq])", allow_module_level=True)


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def _pem(priv: Ed25519PrivateKey) -> bytes:
    return priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def _raw_pub(priv: Ed25519PrivateKey) -> bytes:
    return priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def _payload(artifacts=None) -> dict:
    return AuditBundle.new(
        rrn="RRN-000000000002", robot_md_sha256="a" * 64, artifacts=artifacts or []
    ).to_dict()


def _hybrid_sig(priv, ml, kid: str, message: bytes, *, pq_kid: bool = False) -> dict:
    """The opencastor-ops aggregator shape: alg list + nested sig dict."""
    sig = {
        "kid": kid,
        "alg": ["Ed25519", "ML-DSA-65"],
        "sig": {
            "ed25519": _b64(priv.sign(message)),
            "ml_dsa": _b64(sign_ml_dsa(ml, message)),
            "ed25519_pub": _b64(_raw_pub(priv)),
        },
    }
    if pq_kid:
        sig["pq_kid"] = pq_kid_for(ml.public_key_bytes)
    return sig


def _signed_hybrid_bundle(priv, ml, kid="agg", artifacts=None, **kw) -> dict:
    payload = _payload(artifacts)
    payload["bundle_signature"] = _hybrid_sig(
        priv, ml, kid, canonical_json(payload, exclude="bundle_signature"), **kw
    )
    return payload


def _signed_legacy_bundle(priv, kid="agg") -> dict:
    payload = _payload()
    canon = canonical_json(payload, exclude="bundle_signature")
    payload["bundle_signature"] = {
        "kid": kid,
        "alg": "Ed25519",
        "sig": _b64(priv.sign(canon)),
    }
    return payload


def _verify(payload: dict, **kw):
    kw.setdefault("mode", VerifyMode.AGGREGATOR_TRUST)
    return verify_bundle(json.dumps(payload), **kw)


# ---------------------------------------------------------------------------
# The bug: a garbage ML-DSA half used to pass because only Ed25519 was checked.
# ---------------------------------------------------------------------------


def test_garbage_ml_dsa_half_is_rejected():
    priv = Ed25519PrivateKey.generate()
    payload = _signed_hybrid_bundle(priv, _ML)
    payload["bundle_signature"]["sig"]["ml_dsa"] = _b64(b"\x00" * 3309)

    result = _verify(
        payload,
        kid_to_pem={"agg": _pem(priv)},
        kid_to_ml_dsa={"agg": _ML.public_key_bytes},
    )
    assert result.bundle_signature_ok is False
    assert result.all_ok is False
    assert "ML-DSA-65" in result.bundle_reason


def test_garbage_ml_dsa_half_rejected_without_ml_dsa_resolver():
    """The pre-fix call shape (kid_to_pem only) must not pass a hybrid bundle."""
    priv = Ed25519PrivateKey.generate()
    payload = _signed_hybrid_bundle(priv, _ML)
    payload["bundle_signature"]["sig"]["ml_dsa"] = "ZmFrZQ=="

    result = _verify(payload, kid_to_pem={"agg": _pem(priv)})
    assert result.bundle_signature_ok is False


# ---------------------------------------------------------------------------
# Hybrid: both halves verify against keys on record.
# ---------------------------------------------------------------------------


def test_valid_hybrid_bundle_verifies():
    priv = Ed25519PrivateKey.generate()
    result = _verify(
        _signed_hybrid_bundle(priv, _ML),
        kid_to_pem={"agg": _pem(priv)},
        kid_to_ml_dsa={"agg": _ML.public_key_bytes},
    )
    assert result.bundle_signature_ok is True
    assert result.all_ok is True
    assert result.bundle_profile == "pqc-hybrid-v1"
    assert result.classical_only is False


def test_valid_hybrid_resolves_by_pq_kid_and_callable():
    priv = Ed25519PrivateKey.generate()
    pq_kid = pq_kid_for(_ML.public_key_bytes)
    seen: list[str] = []

    def resolver(k: str) -> bytes | None:
        seen.append(k)
        return _ML.public_key_bytes if k == pq_kid else None

    result = _verify(
        _signed_hybrid_bundle(priv, _ML, pq_kid=True),
        kid_to_pem={"agg": _pem(priv)},
        kid_to_ml_dsa=resolver,
    )
    assert result.bundle_signature_ok is True
    assert seen[0] == pq_kid


def test_hybrid_ml_dsa_signed_by_other_key_is_rejected():
    priv = Ed25519PrivateKey.generate()
    result = _verify(
        _signed_hybrid_bundle(priv, _ML_OTHER),
        kid_to_pem={"agg": _pem(priv)},
        kid_to_ml_dsa={"agg": _ML.public_key_bytes},
    )
    assert result.bundle_signature_ok is False


def test_pq_kid_that_does_not_match_resolved_key_is_rejected():
    priv = Ed25519PrivateKey.generate()
    payload = _signed_hybrid_bundle(priv, _ML)
    payload["bundle_signature"]["pq_kid"] = pq_kid_for(_ML_OTHER.public_key_bytes)
    # pq_kid sits inside bundle_signature, outside the signed bytes.
    result = _verify(
        payload,
        kid_to_pem={"agg": _pem(priv)},
        kid_to_ml_dsa={"agg": _ML.public_key_bytes},
    )
    assert result.bundle_signature_ok is False
    assert "pq_kid" in result.bundle_reason


def test_embedded_ed25519_pub_must_match_key_on_record():
    priv = Ed25519PrivateKey.generate()
    payload = _signed_hybrid_bundle(priv, _ML)
    payload["bundle_signature"]["sig"]["ed25519_pub"] = _b64(
        _raw_pub(Ed25519PrivateKey.generate())
    )
    result = _verify(
        payload,
        kid_to_pem={"agg": _pem(priv)},
        kid_to_ml_dsa={"agg": _ML.public_key_bytes},
    )
    assert result.bundle_signature_ok is False


def test_combined_string_form_verifies_and_rejects_garbage():
    """pqc-hybrid-v1.<ed25519 b64url>.<ml_dsa b64url> in a detached slot."""
    priv = Ed25519PrivateKey.generate()
    payload = _payload()
    canon = canonical_json(payload, exclude="bundle_signature")
    good = (
        f"pqc-hybrid-v1.{_b64url(priv.sign(canon))}."
        f"{_b64url(sign_ml_dsa(_ML, canon))}"
    )
    payload["bundle_signature"] = {"kid": "agg", "alg": "pqc-hybrid-v1", "sig": good}
    keys = {
        "kid_to_pem": {"agg": _pem(priv)},
        "kid_to_ml_dsa": {"agg": _ML.public_key_bytes},
    }
    assert _verify(payload, **keys).bundle_signature_ok is True

    payload["bundle_signature"]["sig"] = good.rsplit(".", 1)[0] + "." + _b64url(
        b"\x00" * 3309
    )
    assert _verify(payload, **keys).bundle_signature_ok is False


# ---------------------------------------------------------------------------
# Missing key, stripped half: no downgrade to Ed25519.
# ---------------------------------------------------------------------------


def test_hybrid_with_unresolvable_ml_dsa_key_is_rejected():
    priv = Ed25519PrivateKey.generate()
    result = _verify(
        _signed_hybrid_bundle(priv, _ML),
        kid_to_pem={"agg": _pem(priv)},
        kid_to_ml_dsa={},
    )
    assert result.bundle_signature_ok is False
    assert "no ML-DSA-65 public key on record" in result.bundle_reason


@pytest.mark.parametrize("strip", ["drop_key", "empty", "alg_only"])
def test_stripped_ml_dsa_half_is_rejected(strip):
    priv = Ed25519PrivateKey.generate()
    payload = _signed_hybrid_bundle(priv, _ML)
    sig = payload["bundle_signature"]
    if strip == "drop_key":
        del sig["sig"]["ml_dsa"]
    elif strip == "empty":
        sig["sig"]["ml_dsa"] = ""
    else:
        # Declares hybrid, carries a bare Ed25519 string.
        sig["sig"] = sig["sig"]["ed25519"]
    result = _verify(
        payload,
        kid_to_pem={"agg": _pem(priv)},
        kid_to_ml_dsa={"agg": _ML.public_key_bytes},
    )
    assert result.bundle_signature_ok is False


def test_stripped_to_legacy_shape_is_rejected_when_signer_has_ml_dsa_key():
    """Anti-downgrade: rewrite a hybrid signature as a plain Ed25519 one."""
    priv = Ed25519PrivateKey.generate()
    payload = _signed_hybrid_bundle(priv, _ML)
    ed_half = payload["bundle_signature"]["sig"]["ed25519"]
    payload["bundle_signature"] = {"kid": "agg", "alg": "Ed25519", "sig": ed_half}

    result = _verify(
        payload,
        kid_to_pem={"agg": _pem(priv)},
        kid_to_ml_dsa={"agg": _ML.public_key_bytes},
    )
    assert result.bundle_signature_ok is False
    assert "downgrade" in result.bundle_reason


# ---------------------------------------------------------------------------
# Legacy Ed25519-only bundles and require_pq.
# ---------------------------------------------------------------------------


def test_legacy_ed25519_bundle_verifies_as_classical_only():
    priv = Ed25519PrivateKey.generate()
    result = _verify(
        _signed_legacy_bundle(priv),
        kid_to_pem={"agg": _pem(priv)},
        kid_to_ml_dsa={},  # signer has no ML-DSA key on record
    )
    assert result.bundle_signature_ok is True
    assert result.all_ok is True
    assert result.bundle_profile == "ed25519"
    assert result.classical_only is True
    assert "classical signature only" in result.bundle_reason


def test_require_pq_rejects_legacy_bundle():
    priv = Ed25519PrivateKey.generate()
    result = _verify(
        _signed_legacy_bundle(priv), kid_to_pem={"agg": _pem(priv)}, require_pq=True
    )
    assert result.bundle_signature_ok is False
    assert "require_pq" in result.bundle_reason


def test_require_pq_accepts_hybrid_bundle():
    priv = Ed25519PrivateKey.generate()
    result = _verify(
        _signed_hybrid_bundle(priv, _ML),
        kid_to_pem={"agg": _pem(priv)},
        kid_to_ml_dsa={"agg": _ML.public_key_bytes},
        require_pq=True,
    )
    assert result.bundle_signature_ok is True


def test_require_pq_rejects_legacy_inner_artifact_in_strict_mode():
    bundle_priv = Ed25519PrivateKey.generate()
    art_priv = Ed25519PrivateKey.generate()
    body = {
        "artifact_type": "cert-gateway-authority",
        "schema_version": "1.0",
        "produced_at": "2026-05-03T19:00:00+00:00",
        "payload": {"pass": 4, "fail": 0},
    }
    art = Artifact(
        **body,
        artifact_signature=Signature(
            kid="art", alg="Ed25519", sig=_b64(art_priv.sign(canonical_json(body)))
        ),
    )
    payload = _signed_hybrid_bundle(bundle_priv, _ML, artifacts=[art])
    keys = {
        "kid_to_pem": {"agg": _pem(bundle_priv), "art": _pem(art_priv)},
        "kid_to_ml_dsa": {"agg": _ML.public_key_bytes},
        "mode": VerifyMode.STRICT,
    }

    relaxed = _verify(payload, **keys)
    assert relaxed.all_ok is True
    assert relaxed.artifact_results[0].profile == "ed25519"
    assert relaxed.classical_only is True

    strict = _verify(payload, require_pq=True, **keys)
    assert strict.bundle_signature_ok is True
    assert strict.artifact_results[0].ok is False
    assert strict.all_ok is False
