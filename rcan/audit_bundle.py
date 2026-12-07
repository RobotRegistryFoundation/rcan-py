"""Audit-bundle v1.0 — construction + verification helpers.

Implements the nested-signature envelope from rcan-spec
``schemas/audit-bundle-v1.json``. Reuses :func:`rcan.encoding.canonical_json`
for cross-language byte parity (the ``exclude`` kwarg drops the signature
field before serializing the pre-image).

Verification requires the ``[crypto]`` extra::

    pip install rcan[crypto]

Construction (``AuditBundle.new`` / ``Artifact`` / ``Signature`` /
:func:`canonical_json` / :func:`hash_robot_md`) has no third-party
dependencies — it works on a base ``rcan`` install.
"""

from __future__ import annotations

import enum
import hashlib
import json
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Union

from rcan.encoding import canonical_json

__all__ = [
    "SCHEMA_VERSION",
    "Signature",
    "Artifact",
    "AuditBundle",
    "VerifyMode",
    "ArtifactVerificationResult",
    "BundleVerificationResult",
    "verify_bundle",
    "canonical_json",
    "hash_robot_md",
]

SCHEMA_VERSION = "1.0"

KidResolver = Union[dict[str, bytes], Callable[[str], bytes | None]]


@dataclass
class Signature:
    kid: str
    # "Ed25519" for the flat/v1.0 shape, or ["Ed25519", "ML-DSA-65"] for the
    # hybrid shape emitted by the opencastor-ops aggregator.
    alg: str | list[str]
    # Base64 string for the flat shape, or a nested dict for hybrid:
    # {"ed25519": b64, "ml_dsa": b64, "ed25519_pub": b64}.
    sig: str | dict[str, str]

    def to_dict(self) -> dict:
        return {"kid": self.kid, "alg": self.alg, "sig": self.sig}


@dataclass
class Artifact:
    artifact_type: str
    schema_version: str
    produced_at: str
    payload: dict
    artifact_signature: Signature

    def to_dict(self) -> dict:
        return {
            "artifact_type": self.artifact_type,
            "schema_version": self.schema_version,
            "produced_at": self.produced_at,
            "payload": self.payload,
            "artifact_signature": self.artifact_signature.to_dict(),
        }


@dataclass
class AuditBundle:
    bundle_id: str
    rrn: str
    robot_md_sha256: str
    signed_at: str
    matrix_version: str = "1.0"
    matrix_signed_at: str | None = None
    operator: dict | None = None
    artifacts: list[Artifact] = field(default_factory=list)
    bundle_signature: Signature | None = None

    @classmethod
    def new(
        cls,
        *,
        rrn: str,
        robot_md_sha256: str,
        artifacts: list[Artifact],
        operator: dict | None = None,
        matrix_signed_at: str | None = None,
    ) -> "AuditBundle":
        return cls(
            bundle_id="bundle_" + secrets.token_hex(16),
            rrn=rrn,
            robot_md_sha256=robot_md_sha256,
            signed_at=datetime.now(tz=timezone.utc).isoformat(),
            matrix_signed_at=matrix_signed_at,
            operator=operator,
            artifacts=artifacts,
        )

    def to_dict(self) -> dict:
        out: dict = {
            "schema_version": SCHEMA_VERSION,
            "bundle_id": self.bundle_id,
            "rrn": self.rrn,
            "robot_md_sha256": self.robot_md_sha256,
            "signed_at": self.signed_at,
            "matrix_version": self.matrix_version,
            "artifacts": [a.to_dict() for a in self.artifacts],
        }
        if self.matrix_signed_at:
            out["matrix_signed_at"] = self.matrix_signed_at
        if self.operator:
            out["operator"] = self.operator
        if self.bundle_signature:
            out["bundle_signature"] = self.bundle_signature.to_dict()
        return out


class VerifyMode(enum.Enum):
    STRICT = "strict"  # verify every inner artifact + bundle
    AGGREGATOR_TRUST = "aggregator_trust"  # verify only the outer bundle signature


@dataclass
class ArtifactVerificationResult:
    artifact_type: str
    kid: str
    ok: bool
    reason: str
    # "pqc-hybrid-v1" (both halves verified), "ed25519" (legacy, classical
    # signature only), or None when the signature did not verify.
    profile: str | None = None


@dataclass
class BundleVerificationResult:
    bundle_signature_ok: bool
    artifact_results: list[ArtifactVerificationResult]
    all_ok: bool
    bundle_reason: str = ""
    bundle_profile: str | None = None

    @property
    def classical_only(self) -> bool:
        """True if any signature that verified is Ed25519 only (no ML-DSA-65)."""
        profiles = [self.bundle_profile] if self.bundle_signature_ok else []
        profiles += [r.profile for r in self.artifact_results if r.ok]
        return LEGACY_PROFILE in profiles


HYBRID_PROFILE = "pqc-hybrid-v1"
LEGACY_PROFILE = "ed25519"
_ML_DSA_ALG = "ML-DSA-65"


def verify_bundle(
    bundle_json: str,
    *,
    mode: VerifyMode,
    kid_to_pem: KidResolver,
    kid_to_ml_dsa: KidResolver | None = None,
    require_pq: bool = False,
    kid_to_pq_pub: KidResolver | None = None,
) -> BundleVerificationResult:
    """Verify a bundle and, in STRICT mode, every inner artifact.

    Args:
        bundle_json: The bundle as received.
        mode: ``STRICT`` or ``AGGREGATOR_TRUST``.
        kid_to_pem: Resolves a signature's ``kid`` to the signer's Ed25519
            public key (PEM). A dict ``{kid: pem}`` or a callable
            ``(kid) -> pem | None``.
        kid_to_ml_dsa: Resolves a signer to its raw ML-DSA-65 public key
            (1952 bytes), the key RRF ``/v2/keys/{pq_kid}`` or a trust store
            holds. Same dict-or-callable shape. Looked up by the signature's
            ``pq_kid`` when it carries one, then by ``kid``.
        require_pq: Reject Ed25519-only (classical) signatures.
        kid_to_pq_pub: Optional backwards-compatible alias for ``kid_to_ml_dsa``.

    Signature rules (rcan-spec ``docs/crypto/pqc-profile.md``, pqc-hybrid-v1):

    - A signature that declares hybrid (``alg`` lists ``ML-DSA-65`` or is
      ``pqc-hybrid-v1``, or ``sig`` is the nested dict or the combined
      ``pqc-hybrid-v1.<ed25519>.<ml_dsa>`` string) verifies only if both
      halves verify against keys on record. If the ML-DSA-65 key cannot be
      resolved it fails; it never falls back to Ed25519 alone.
    - An Ed25519-only signature fails if ``kid_to_ml_dsa`` has an ML-DSA-65
      key for that signer (a stripped hybrid signature), or if
      ``require_pq`` is set. Otherwise it verifies with profile
      ``"ed25519"``: classical signature only.

    Without ``kid_to_ml_dsa`` no hybrid signature can verify, and the
    downgrade check above has no keys to check against: pass it.

    Requires the ``[crypto]`` extra, plus ``[pq]`` to check ML-DSA-65 halves.
    """
    ml_dsa_resolver = kid_to_ml_dsa if kid_to_ml_dsa is not None else kid_to_pq_pub
    data = json.loads(bundle_json)
    bundle_sig = data.get("bundle_signature")
    if not bundle_sig:
        return BundleVerificationResult(
            bundle_signature_ok=False,
            artifact_results=[],
            all_ok=False,
            bundle_reason="bundle has no bundle_signature",
        )

    bundle_check = _verify_signature(
        canonical_json(data, exclude="bundle_signature"),
        bundle_sig,
        kid_to_pem,
        ml_dsa_resolver,
        require_pq,
    )

    artifact_results: list[ArtifactVerificationResult] = []
    if mode == VerifyMode.STRICT:
        for art in data.get("artifacts", []):
            sig = art.get("artifact_signature")
            check = _verify_signature(
                canonical_json(art, exclude="artifact_signature"),
                sig,
                kid_to_pem,
                ml_dsa_resolver,
                require_pq,
            )
            artifact_results.append(
                ArtifactVerificationResult(
                    artifact_type=art.get("artifact_type", "(unknown)"),
                    kid=sig.get("kid", "(none)") if isinstance(sig, dict) else "(none)",
                    ok=check.ok,
                    reason=check.reason,
                    profile=check.profile,
                )
            )

    all_ok = bundle_check.ok and all(r.ok for r in artifact_results)
    return BundleVerificationResult(
        bundle_signature_ok=bundle_check.ok,
        artifact_results=artifact_results,
        all_ok=all_ok,
        bundle_reason=bundle_check.reason,
        bundle_profile=bundle_check.profile,
    )


@dataclass
class _SigCheck:
    ok: bool
    reason: str
    profile: str | None = None


def _fail(reason: str) -> _SigCheck:
    return _SigCheck(ok=False, reason=reason)


def _resolve(resolver: KidResolver | None, key: str) -> bytes | None:
    if resolver is None:
        return None
    if isinstance(resolver, dict):
        return resolver.get(key)
    try:
        return resolver(key)
    except KeyError:
        return None


def _resolve_ml_dsa(
    sig_obj: dict, kid: str, kid_to_ml_dsa: KidResolver | None
) -> bytes | None:
    pq_kid = sig_obj.get("pq_kid")
    if isinstance(pq_kid, str) and pq_kid:
        key = _resolve(kid_to_ml_dsa, pq_kid)
        if key:
            return key
    return _resolve(kid_to_ml_dsa, kid) or None


def _declares_hybrid(alg: Any, sig_value: Any) -> bool:
    if isinstance(alg, list) and _ML_DSA_ALG in alg:
        return True
    if alg == HYBRID_PROFILE:
        return True
    if isinstance(sig_value, dict):
        return True
    return isinstance(sig_value, str) and sig_value.startswith(HYBRID_PROFILE + ".")


def _b64url_decode(s: str) -> bytes:
    import base64

    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _hybrid_halves(sig_value: Any) -> tuple[bytes, bytes, bytes | None] | str:
    """Return (ed25519_sig, ml_dsa_sig, embedded_ed25519_pub), or a failure reason."""
    import base64
    import binascii

    try:
        if isinstance(sig_value, dict):
            ed = sig_value.get("ed25519")
            ml = sig_value.get("ml_dsa")
            pub = sig_value.get("ed25519_pub")
            if not isinstance(ed, str) or not ed:
                return "hybrid signature is missing its Ed25519 half"
            if not isinstance(ml, str) or not ml:
                return "hybrid signature is missing its ML-DSA-65 half"
            if pub is not None and not isinstance(pub, str):
                return "hybrid signature has a malformed ed25519_pub"
            return (
                base64.b64decode(ed),
                base64.b64decode(ml),
                base64.b64decode(pub) if pub else None,
            )
        if isinstance(sig_value, str) and sig_value.startswith(HYBRID_PROFILE + "."):
            parts = sig_value.split(".")
            if len(parts) != 3 or not parts[1]:
                return "malformed pqc-hybrid-v1 signature string"
            if not parts[2]:
                return "hybrid signature is missing its ML-DSA-65 half"
            return _b64url_decode(parts[1]), _b64url_decode(parts[2]), None
    except (binascii.Error, ValueError, TypeError):
        return "hybrid signature is not valid base64"
    return "signature declares ML-DSA-65 but is missing its ML-DSA-65 half"


def _verify_signature(
    message: bytes,
    sig_obj: dict | None,
    kid_to_pem: KidResolver,
    kid_to_ml_dsa: KidResolver | None = None,
    require_pq: bool = False,
) -> _SigCheck:
    try:
        import base64
        import binascii

        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as exc:  # pragma: no cover
        raise ImportError(
            "rcan.audit_bundle.verify_bundle requires the [crypto] extra: "
            "pip install rcan[crypto]"
        ) from exc

    if not isinstance(sig_obj, dict):
        return _fail("no signature")
    kid = sig_obj.get("kid")
    if not isinstance(kid, str) or not kid:
        return _fail("signature has no kid")
    pem = _resolve(kid_to_pem, kid)
    if pem is None:
        return _fail(f"no Ed25519 public key on record for kid {kid!r}")
    try:
        pub = serialization.load_pem_public_key(pem)
    except (ValueError, TypeError):
        return _fail(f"Ed25519 key on record for kid {kid!r} is not a valid PEM key")
    if not isinstance(pub, Ed25519PublicKey):
        return _fail(f"key on record for kid {kid!r} is not an Ed25519 key")

    alg = sig_obj.get("alg")
    sig_value = sig_obj.get("sig")

    if not _declares_hybrid(alg, sig_value):
        # Ed25519-only (legacy v1.0 shape).
        if require_pq:
            return _fail(
                "classical signature only (Ed25519), rejected because require_pq is set"
            )
        if _resolve_ml_dsa(sig_obj, kid, kid_to_ml_dsa) is not None:
            return _fail(
                f"Ed25519-only signature, but signer {kid!r} has an ML-DSA-65 key "
                "on record: possible downgrade (stripped ML-DSA-65 half)"
            )
        if not isinstance(sig_value, str) or not sig_value:
            return _fail("signature has no sig value")
        try:
            pub.verify(base64.b64decode(sig_value), message)
        except (InvalidSignature, ValueError, TypeError, binascii.Error):
            return _fail("Ed25519 signature did not verify")
        return _SigCheck(
            ok=True,
            reason="ok: classical signature only (Ed25519)",
            profile=LEGACY_PROFILE,
        )

    # pqc-hybrid-v1: both halves REQUIRED, against keys on record.
    halves = _hybrid_halves(sig_value)
    if isinstance(halves, str):
        return _fail(halves)
    ed_sig, ml_sig, embedded_pub = halves

    if embedded_pub is not None:
        on_record = pub.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        if embedded_pub != on_record:
            return _fail(
                f"ed25519_pub in the signature does not match the key on record "
                f"for kid {kid!r}"
            )

    ml_pub = _resolve_ml_dsa(sig_obj, kid, kid_to_ml_dsa)
    if ml_pub is None:
        return _fail(
            f"no ML-DSA-65 public key on record for signer {kid!r}; a hybrid "
            "signature verifies only with both keys (pass kid_to_ml_dsa)"
        )
    pq_kid = sig_obj.get("pq_kid")
    if pq_kid is not None and pq_kid != hashlib.sha256(ml_pub).hexdigest()[:8]:
        return _fail("pq_kid does not match the ML-DSA-65 key on record")

    try:
        pub.verify(ed_sig, message)
    except InvalidSignature:
        return _fail("Ed25519 half did not verify")

    from rcan.crypto import verify_ml_dsa
    from rcan.exceptions import RCANSignatureError

    try:
        verify_ml_dsa(ml_pub, message, ml_sig)
    except RCANSignatureError:
        return _fail("ML-DSA-65 half did not verify")
    return _SigCheck(ok=True, reason="ok", profile=HYBRID_PROFILE)


def hash_robot_md(content: bytes) -> str:
    """Compute the ``robot_md_sha256`` field for a given ROBOT.md body."""
    return hashlib.sha256(content).hexdigest()
