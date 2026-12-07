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


@dataclass
class BundleVerificationResult:
    bundle_signature_ok: bool
    artifact_results: list[ArtifactVerificationResult]
    all_ok: bool


def verify_bundle(
    bundle_json: str,
    *,
    mode: VerifyMode,
    kid_to_pem: KidResolver,
    kid_to_pq_pub: KidResolver | None = None,
) -> BundleVerificationResult:
    """Verify a bundle.

    ``kid_to_pem`` resolves a kid to its Ed25519 PEM public key.
    ``kid_to_pq_pub`` resolves a kid to its raw ML-DSA-65 public key bytes
    (1952 bytes) — required whenever a signature declares ``ML-DSA-65`` /
    hybrid signing per RCAN v3.2 profile freeze (fail closed if absent or
    invalid).

    Accepts either a dict ``{kid: key_bytes}`` or a callable
    ``(kid) -> key_bytes | None``. Requires the ``[crypto]`` extra (and
    ``[pq]`` for hybrid ML-DSA-65 verification).
    """
    data = json.loads(bundle_json)
    bundle_sig = data.get("bundle_signature")
    if not bundle_sig:
        return BundleVerificationResult(
            bundle_signature_ok=False,
            artifact_results=[],
            all_ok=False,
        )

    bundle_ok = _verify_signature(
        canonical_json(data, exclude="bundle_signature"),
        bundle_sig,
        kid_to_pem,
        kid_to_pq_pub=kid_to_pq_pub,
    )

    artifact_results: list[ArtifactVerificationResult] = []
    if mode == VerifyMode.STRICT:
        for art in data.get("artifacts", []):
            sig = art.get("artifact_signature")
            ok = _verify_signature(
                canonical_json(art, exclude="artifact_signature"),
                sig,
                kid_to_pem,
                kid_to_pq_pub=kid_to_pq_pub,
            )
            artifact_results.append(
                ArtifactVerificationResult(
                    artifact_type=art.get("artifact_type", "(unknown)"),
                    kid=sig["kid"] if sig else "(none)",
                    ok=ok,
                    reason="ok" if ok else "signature did not verify",
                )
            )

    all_ok = bundle_ok and all(r.ok for r in artifact_results)
    return BundleVerificationResult(
        bundle_signature_ok=bundle_ok,
        artifact_results=artifact_results,
        all_ok=all_ok,
    )


def _resolve_kid(resolver: KidResolver | None, kid: str) -> bytes | None:
    if resolver is None:
        return None
    if isinstance(resolver, dict):
        return resolver.get(kid)
    return resolver(kid)


def _declares_mldsa(alg: Any) -> bool:
    if isinstance(alg, str):
        return alg.lower() in ("ml-dsa-65", "pqc-hybrid-v1", "hybrid-ed25519-ml-dsa-65")
    if isinstance(alg, list):
        return any(
            isinstance(a, str) and a.lower() == "ml-dsa-65"
            for a in alg
        )
    return False


def _verify_signature(
    message: bytes,
    sig_obj: dict | None,
    kid_to_pem: KidResolver,
    *,
    kid_to_pq_pub: KidResolver | None = None,
) -> bool:
    try:
        import base64

        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as exc:  # pragma: no cover
        raise ImportError(
            "rcan.audit_bundle.verify_bundle requires the [crypto] extra: "
            "pip install rcan[crypto]"
        ) from exc

    if sig_obj is None or not isinstance(sig_obj, dict):
        return False
    kid = sig_obj.get("kid")
    if not isinstance(kid, str) or not kid:
        return False
    pem = _resolve_kid(kid_to_pem, kid)
    if pem is None:
        return False
    try:
        pub = serialization.load_pem_public_key(pem)
    except ValueError:
        return False
    if not isinstance(pub, Ed25519PublicKey):
        return False

    alg = sig_obj.get("alg")
    sig_value = sig_obj.get("sig")
    if sig_value is None:
        return False

    is_hybrid = isinstance(sig_value, dict) or _declares_mldsa(alg)
    try:
        if is_hybrid:
            if not isinstance(sig_value, dict):
                return False
            ed_sig_b64 = sig_value.get("ed25519")
            ml_sig_b64 = sig_value.get("ml_dsa")
            if not isinstance(ed_sig_b64, str) or not ed_sig_b64:
                return False
            if not isinstance(ml_sig_b64, str) or not ml_sig_b64:
                return False
            # Verify Ed25519 half
            pub.verify(base64.b64decode(ed_sig_b64, validate=True), message)
            # Verify ML-DSA-65 half (fail closed per RCAN v3.2 profile freeze)
            pq_pub = _resolve_kid(kid_to_pq_pub, kid)
            if pq_pub is None:
                return False
            from rcan.crypto import verify_ml_dsa
            from rcan.exceptions import RCANSignatureError

            try:
                verify_ml_dsa(pq_pub, message, base64.b64decode(ml_sig_b64, validate=True))
            except (RCANSignatureError, ImportError):
                return False
            return True

        # Classical Ed25519 flat signature
        if alg is not None and isinstance(alg, str) and alg.lower() != "ed25519":
            return False
        if not isinstance(sig_value, str) or not sig_value:
            return False
        pub.verify(base64.b64decode(sig_value, validate=True), message)
    except (InvalidSignature, KeyError, ValueError, TypeError):
        return False
    return True


def hash_robot_md(content: bytes) -> str:
    """Compute the ``robot_md_sha256`` field for a given ROBOT.md body."""
    return hashlib.sha256(content).hexdigest()
