"""
rcan.crypto: ML-DSA-65 signing primitives (NIST FIPS 204).

Provides ML-DSA-65 key generation, signing, and verification, plus hybrid
Ed25519 + ML-DSA-65 support and JWK encoding for public key exchange.
Signatures are FIPS 204 pure mode with an empty context string.

Backend: pyca ``cryptography>=50``
(``cryptography.hazmat.primitives.asymmetric.mldsa``, backed by OpenSSL)::

    pip install rcan[pq]

Private keys are stored as the 32-byte FIPS 204 seed. Older key files that
hold only the 4032-byte expanded secret key still sign, through the
pure-Python ``dilithium-py`` package (``pip install rcan[pq-legacy]``).
dilithium-py is reference code and is not hardened against side channels,
so rotate those keys to seed-based ones when you can.

Example::

    from rcan.crypto import generate_ml_dsa_keypair, sign_ml_dsa, verify_ml_dsa

    kp = generate_ml_dsa_keypair()
    sig = sign_ml_dsa(kp, b"hello")
    verify_ml_dsa(kp.public_key_bytes, b"hello", sig)

Spec: https://rcan.dev/spec/v2.2#section-7-2
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

from rcan.exceptions import RCANSignatureError

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

ML_DSA_ALG = "ml-dsa-65"
HYBRID_ALG = "hybrid-ed25519-ml-dsa-65"
# rcan-spec docs/crypto/pqc-profile.md combined detached-signature string
PQC_HYBRID_V1 = "pqc-hybrid-v1"

# ML-DSA-65 key/signature sizes
ML_DSA_PK_BYTES = 1952
ML_DSA_SK_BYTES = 4032  # legacy expanded secret key (dilithium-py)
ML_DSA_SIG_BYTES = 3309
ML_DSA_SEED_BYTES = 32  # FIPS 204 seed; what new keys store


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _require_pyca_mldsa() -> Any:
    """Return pyca's ``mldsa`` module or raise ImportError."""
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa

        return mldsa
    except ImportError as exc:
        raise ImportError(
            "ML-DSA-65 requires the 'cryptography' package, version 50 or later "
            "(OpenSSL-backed ML-DSA). Install with: pip install 'rcan[pq]'"
        ) from exc


def _require_mldsa() -> Any:
    """Return dilithium-py's ML_DSA_65 class or raise ImportError.

    Only used for legacy expanded (4032-byte) secret keys, and as a verify
    fallback when the installed ``cryptography`` has no ML-DSA support.
    """
    try:
        from dilithium_py.ml_dsa import ML_DSA_65  # type: ignore[import]

        return ML_DSA_65
    except ImportError as exc:
        raise ImportError(
            "This ML-DSA-65 key is a legacy expanded secret key (4032 bytes), "
            "which only the 'dilithium-py' package can sign with. Install it "
            "with: pip install 'rcan[pq-legacy]'. Better: rotate to a new "
            "seed-based key (generate_ml_dsa_keypair()), which signs through "
            "OpenSSL via 'cryptography'."
        ) from exc


def _mldsa_keygen() -> tuple[bytes, bytes]:
    """Generate an ML-DSA-65 key. Returns ``(public_key, seed)``."""
    mldsa = _require_pyca_mldsa()
    sk = mldsa.MLDSA65PrivateKey.generate()
    return sk.public_key().public_bytes_raw(), sk.private_bytes_raw()


def _mldsa_public_from_seed(seed: bytes) -> bytes:
    """Derive the raw ML-DSA-65 public key from a 32-byte FIPS 204 seed."""
    if len(seed) != ML_DSA_SEED_BYTES:
        raise RCANSignatureError(
            f"ML-DSA-65 seed must be {ML_DSA_SEED_BYTES} bytes, got {len(seed)}"
        )
    mldsa = _require_pyca_mldsa()
    return mldsa.MLDSA65PrivateKey.from_seed_bytes(seed).public_key().public_bytes_raw()


def _mldsa_sign(seed: bytes | None, secret_key: bytes | None, message: bytes) -> bytes:
    """Sign with a seed (pyca) or, failing that, a legacy expanded key."""
    if seed is not None:
        if len(seed) != ML_DSA_SEED_BYTES:
            raise RCANSignatureError(
                f"ML-DSA-65 seed must be {ML_DSA_SEED_BYTES} bytes, got {len(seed)}"
            )
        mldsa = _require_pyca_mldsa()
        return mldsa.MLDSA65PrivateKey.from_seed_bytes(seed).sign(message)
    if secret_key is None:
        raise RCANSignatureError("Cannot sign: private key not available")
    if len(secret_key) == ML_DSA_SEED_BYTES:
        # A 32-byte "secret key" is a seed stored in the legacy slot.
        return _mldsa_sign(secret_key, None, message)
    ML_DSA_65 = _require_mldsa()
    return ML_DSA_65.sign(secret_key, message)


def _mldsa_verify(public_key: bytes, message: bytes, signature: bytes) -> None:
    """Verify an ML-DSA-65 signature; raise RCANSignatureError if invalid."""
    try:
        mldsa = _require_pyca_mldsa()
    except ImportError:
        mldsa = None
    if mldsa is None:
        # Verifying touches only public data, so the pure-Python fallback is
        # acceptable here when the installed cryptography predates ML-DSA.
        try:
            ML_DSA_65 = _require_mldsa()
        except ImportError:
            _require_pyca_mldsa()  # re-raise the pyca install hint
            raise
        try:
            ok = ML_DSA_65.verify(public_key, message, signature)
        except Exception as exc:
            raise RCANSignatureError(f"ML-DSA-65 verification error: {exc}") from exc
        if not ok:
            raise RCANSignatureError("ML-DSA-65 signature verification failed")
        return

    from cryptography.exceptions import InvalidSignature

    try:
        pub = mldsa.MLDSA65PublicKey.from_public_bytes(public_key)
    except Exception as exc:
        raise RCANSignatureError(f"ML-DSA-65 verification error: {exc}") from exc
    try:
        pub.verify(signature, message)
    except InvalidSignature as exc:
        raise RCANSignatureError("ML-DSA-65 signature verification failed") from exc
    except Exception as exc:
        raise RCANSignatureError(f"ML-DSA-65 verification error: {exc}") from exc


def _require_ed25519() -> Any:
    """Return Ed25519PrivateKey module or raise ImportError."""
    try:
        from cryptography.hazmat.primitives.asymmetric import ed25519

        return ed25519
    except ImportError as exc:
        raise ImportError(
            "Ed25519 hybrid signing requires the 'cryptography' package. "
            "Install with: pip install cryptography"
        ) from exc


# ---------------------------------------------------------------------------
# MlDsaKeyPair
# ---------------------------------------------------------------------------


@dataclass
class MlDsaKeyPair:
    """
    An ML-DSA-65 (FIPS 204) key pair.

    The private half is either the 32-byte FIPS 204 seed (``_seed``, what new
    keys carry and what pyca ``cryptography`` signs with) or, for keys made by
    older releases, the 4032-byte expanded secret key (``_secret_key``),
    which only dilithium-py can sign with. When both are set the seed wins.

    Attributes:
        key_id:           8-char hex derived from SHA-256 of public key.
        public_key_bytes: Raw public key bytes (1952 bytes).
        _secret_key:      Legacy expanded private key (4032 bytes), or None.
        _seed:            32-byte FIPS 204 seed, or None.
    """

    key_id: str
    public_key_bytes: bytes
    _secret_key: bytes | None = field(default=None, repr=False)
    _seed: bytes | None = field(default=None, repr=False)

    @property
    def has_private_key(self) -> bool:
        return self._seed is not None or self._secret_key is not None

    @property
    def seed(self) -> bytes | None:
        """The 32-byte FIPS 204 seed, or None for public-only and legacy keys."""
        return self._seed

    @property
    def is_legacy(self) -> bool:
        """True when the only private material is a legacy expanded key."""
        return self._seed is None and self._secret_key is not None

    @classmethod
    def from_seed(cls, seed: bytes) -> MlDsaKeyPair:
        """Build a key pair from a 32-byte FIPS 204 seed (derives the public key)."""
        pk = _mldsa_public_from_seed(seed)
        return cls(
            key_id=hashlib.sha256(pk).hexdigest()[:8],
            public_key_bytes=pk,
            _seed=bytes(seed),
        )

    def to_json_dict(self) -> dict[str, str]:
        """The ``ml_dsa`` object of a key file: ``{"pub", "seed"}`` (base64).

        Legacy keys write ``{"pub", "sec"}`` instead; public-only keys write
        ``{"pub"}``. Never log the result: it holds the private key.
        """
        out = {"pub": base64.b64encode(self.public_key_bytes).decode("ascii")}
        if self._seed is not None:
            out["seed"] = base64.b64encode(self._seed).decode("ascii")
        elif self._secret_key is not None:
            out["sec"] = base64.b64encode(self._secret_key).decode("ascii")
        return out

    @classmethod
    def from_json_dict(cls, d: dict[str, Any]) -> MlDsaKeyPair:
        """Read the ``ml_dsa`` object of a key file (see :meth:`to_json_dict`).

        Accepts ``seed`` (preferred) and the legacy ``sec`` field. When a seed
        is present the public key it derives must equal ``pub``.

        Raises:
            RCANSignatureError: On missing or inconsistent fields.
        """
        try:
            pub_b64 = d.get("pub")
            seed_b64 = d.get("seed")
            sec_b64 = d.get("sec")
            pub = base64.b64decode(pub_b64, validate=True) if pub_b64 else None
            seed = base64.b64decode(seed_b64, validate=True) if seed_b64 else None
            sec = base64.b64decode(sec_b64, validate=True) if sec_b64 else None
        except (ValueError, TypeError, AttributeError) as exc:
            raise RCANSignatureError(f"Invalid ML-DSA key file entry: {exc}") from exc
        if seed is not None:
            kp = cls.from_seed(seed)
            if pub is not None and pub != kp.public_key_bytes:
                raise RCANSignatureError(
                    "ML-DSA key file: 'pub' does not match the key derived from 'seed'"
                )
            if sec is not None:
                kp._secret_key = sec
            return kp
        if pub is None:
            raise RCANSignatureError("ML-DSA key file entry has no 'pub' or 'seed'")
        if sec is not None and len(sec) == ML_DSA_SEED_BYTES:
            return cls.from_json_dict({"pub": pub_b64, "seed": sec_b64})
        return cls(
            key_id=hashlib.sha256(pub).hexdigest()[:8],
            public_key_bytes=pub,
            _secret_key=sec,
        )

    def __repr__(self) -> str:
        if self._seed is not None:
            mode = "private+public"
        elif self._secret_key is not None:
            mode = "private+public, legacy expanded key"
        else:
            mode = "public-only"
        return f"MlDsaKeyPair(key_id={self.key_id!r}, alg={ML_DSA_ALG!r}, {mode})"


# ---------------------------------------------------------------------------
# HybridSignature
# ---------------------------------------------------------------------------


@dataclass
class HybridSignature:
    """
    Combined Ed25519 + ML-DSA-65 signature.

    Both signatures cover the same message bytes. Verification requires
    both to pass.

    Attributes:
        ed25519_sig:  Ed25519 signature bytes (64 bytes).
        ml_dsa_sig:   ML-DSA-65 signature bytes (3309 bytes).
        kid:          Key ID (derived from ML-DSA-65 public key).
    """

    ed25519_sig: bytes
    ml_dsa_sig: bytes
    kid: str

    def to_dict(self) -> dict[str, str]:
        return {
            "alg": HYBRID_ALG,
            "kid": self.kid,
            "ed25519": base64.urlsafe_b64encode(self.ed25519_sig).rstrip(b"=").decode(),
            "ml_dsa": base64.urlsafe_b64encode(self.ml_dsa_sig).rstrip(b"=").decode(),
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "HybridSignature":
        alg = d.get("alg", "")
        if alg != HYBRID_ALG:
            raise RCANSignatureError(
                f"Expected alg={HYBRID_ALG!r}, got {alg!r}"
            )
        try:
            ed_sig = base64.urlsafe_b64decode(d["ed25519"] + "==")
            ml_sig = base64.urlsafe_b64decode(d["ml_dsa"] + "==")
        except (KeyError, Exception) as exc:
            raise RCANSignatureError(f"Invalid hybrid signature dict: {exc}") from exc
        return cls(ed25519_sig=ed_sig, ml_dsa_sig=ml_sig, kid=d.get("kid", ""))


# ---------------------------------------------------------------------------
# Key generation
# ---------------------------------------------------------------------------


def generate_ml_dsa_keypair() -> MlDsaKeyPair:
    """Generate a new ML-DSA-65 key pair.

    The private key is held as a 32-byte FIPS 204 seed and generated by
    OpenSSL through pyca ``cryptography``.

    Returns:
        :class:`MlDsaKeyPair` with both private and public key.

    Raises:
        ImportError: If cryptography>=50 is not installed.
    """
    pk, seed = _mldsa_keygen()
    kid = hashlib.sha256(pk).hexdigest()[:8]
    return MlDsaKeyPair(key_id=kid, public_key_bytes=pk, _seed=seed)


# ---------------------------------------------------------------------------
# ML-DSA-65 sign / verify
# ---------------------------------------------------------------------------


def sign_ml_dsa(keypair: MlDsaKeyPair, message: bytes) -> bytes:
    """Sign *message* with ML-DSA-65.

    Args:
        keypair: :class:`MlDsaKeyPair` with private key available.
        message: Raw bytes to sign.

    Returns:
        ML-DSA-65 signature bytes (~3309 bytes).

    Seed-based keys sign through pyca ``cryptography`` (OpenSSL). Legacy
    keys that hold only the expanded 4032-byte secret sign through
    dilithium-py if it is installed.

    Raises:
        RCANSignatureError: If the keypair has no private key.
        ImportError:        If the needed backend is not installed (for a
                            legacy key without dilithium-py, the message
                            says to rotate the key).
    """
    return _mldsa_sign(keypair._seed, keypair._secret_key, message)


def verify_ml_dsa(public_key_bytes: bytes, message: bytes, signature: bytes) -> None:
    """Verify an ML-DSA-65 signature.

    Args:
        public_key_bytes: Raw ML-DSA-65 public key (1952 bytes).
        message:          The signed message bytes.
        signature:        ML-DSA-65 signature bytes (~3309 bytes).

    Raises:
        RCANSignatureError: If the signature is invalid.
        ImportError:        If neither cryptography>=50 nor dilithium-py is
                            installed.
    """
    _mldsa_verify(public_key_bytes, message, signature)


# ---------------------------------------------------------------------------
# Hybrid Ed25519 + ML-DSA-65 sign / verify
# ---------------------------------------------------------------------------


def sign_hybrid(
    ml_dsa_keypair: MlDsaKeyPair,
    ed25519_private_key_bytes: bytes,
    message: bytes,
) -> HybridSignature:
    """Sign *message* with both Ed25519 and ML-DSA-65.

    Both signatures cover the same *message* bytes. The hybrid scheme
    provides defence-in-depth: compromising one algorithm does not break
    the other.

    Args:
        ml_dsa_keypair:           :class:`MlDsaKeyPair` with private key.
        ed25519_private_key_bytes: 32-byte Ed25519 private key seed.
        message:                   Raw bytes to sign.

    Returns:
        :class:`HybridSignature`.

    Raises:
        RCANSignatureError: If either keypair has no private key.
        ImportError:        If cryptography (>=50 for ML-DSA) is not installed.
    """
    ed25519 = _require_ed25519()

    ed_private = ed25519.Ed25519PrivateKey.from_private_bytes(ed25519_private_key_bytes)
    ed_sig = ed_private.sign(message)

    ml_sig = sign_ml_dsa(ml_dsa_keypair, message)

    return HybridSignature(
        ed25519_sig=ed_sig,
        ml_dsa_sig=ml_sig,
        kid=ml_dsa_keypair.key_id,
    )


def verify_hybrid(
    ml_dsa_public_key_bytes: bytes,
    ed25519_public_key_bytes: bytes,
    message: bytes,
    hybrid_sig: HybridSignature,
) -> None:
    """Verify a :class:`HybridSignature` over *message*.

    Both Ed25519 and ML-DSA-65 signatures must be valid.

    Args:
        ml_dsa_public_key_bytes:   Raw ML-DSA-65 public key (1952 bytes).
        ed25519_public_key_bytes:  32-byte Ed25519 public key.
        message:                   The signed message bytes.
        hybrid_sig:                :class:`HybridSignature` to verify.

    Raises:
        RCANSignatureError: If either signature is invalid.
        ImportError:        If cryptography (>=50 for ML-DSA) is not installed.
    """
    ed25519 = _require_ed25519()

    # Verify Ed25519
    try:
        from cryptography.exceptions import InvalidSignature

        ed_pub = ed25519.Ed25519PublicKey.from_public_bytes(ed25519_public_key_bytes)
        ed_pub.verify(hybrid_sig.ed25519_sig, message)
    except InvalidSignature as exc:
        raise RCANSignatureError("Hybrid: Ed25519 signature verification failed") from exc
    except Exception as exc:
        raise RCANSignatureError(f"Hybrid: Ed25519 verification error: {exc}") from exc

    # Verify ML-DSA-65
    verify_ml_dsa(ml_dsa_public_key_bytes, message, hybrid_sig.ml_dsa_sig)


def _b64url_nopad(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def _b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def sign_pqc_hybrid_v1(
    ml_dsa_keypair: MlDsaKeyPair,
    ed25519_private_key_bytes: bytes,
    message: bytes,
) -> str:
    """Sign *message* and return the ``pqc-hybrid-v1`` combined string.

    Format (rcan-spec ``docs/crypto/pqc-profile.md``)::

        pqc-hybrid-v1.<ed25519 base64url, no padding>.<ml_dsa base64url, no padding>

    Both halves cover the same *message* bytes. Use this for existing
    detached-signature slots (RURI ``?sig=``, ``firmware_hash``,
    ``attestation_ref``, M2M tokens).
    """
    hs = sign_hybrid(ml_dsa_keypair, ed25519_private_key_bytes, message)
    return f"{PQC_HYBRID_V1}.{_b64url_nopad(hs.ed25519_sig)}.{_b64url_nopad(hs.ml_dsa_sig)}"


def verify_pqc_hybrid_v1(
    signature: str,
    ml_dsa_public_key_bytes: bytes,
    ed25519_public_key_bytes: bytes,
    message: bytes,
) -> None:
    """Verify a ``pqc-hybrid-v1`` combined signature string over *message*.

    Both halves are required and both must verify.

    Raises:
        RCANSignatureError: If the string is malformed or either half fails.
    """
    parts = signature.split(".") if isinstance(signature, str) else []
    if len(parts) != 3 or parts[0] != PQC_HYBRID_V1 or not parts[1] or not parts[2]:
        raise RCANSignatureError("Not a pqc-hybrid-v1 signature (need both halves)")
    try:
        ed_sig = _b64url_decode(parts[1])
        ml_sig = _b64url_decode(parts[2])
    except (ValueError, TypeError) as exc:
        raise RCANSignatureError(f"Invalid base64url in pqc-hybrid-v1 signature: {exc}") from exc
    verify_hybrid(
        ml_dsa_public_key_bytes,
        ed25519_public_key_bytes,
        message,
        HybridSignature(ed25519_sig=ed_sig, ml_dsa_sig=ml_sig, kid=""),
    )


# ---------------------------------------------------------------------------
# JWK encoding / decoding for ML-DSA-65 public keys
# ---------------------------------------------------------------------------


def encode_public_key_jwk(keypair: MlDsaKeyPair) -> dict[str, str]:
    """Encode an ML-DSA-65 public key as a JWK-like dict.

    Uses the ``OKP`` key type with ``crv: ML-DSA-65`` as specified in
    draft-ietf-cose-dilithium.

    Args:
        keypair: :class:`MlDsaKeyPair` (public key only is sufficient).

    Returns:
        Dict with ``kty``, ``crv``, ``x``, and ``kid`` fields.
    """
    x = base64.urlsafe_b64encode(keypair.public_key_bytes).rstrip(b"=").decode()
    return {
        "kty": "OKP",
        "crv": "ML-DSA-65",
        "x": x,
        "kid": keypair.key_id,
        "use": "sig",
        "alg": ML_DSA_ALG,
    }


def decode_public_key_jwk(jwk: dict[str, Any]) -> MlDsaKeyPair:
    """Decode an ML-DSA-65 JWK dict into a public-only :class:`MlDsaKeyPair`.

    Args:
        jwk: Dict as produced by :func:`encode_public_key_jwk`.

    Returns:
        Public-only :class:`MlDsaKeyPair`.

    Raises:
        RCANSignatureError: If the JWK is missing required fields or has
                            an unexpected key type/curve.
    """
    kty = jwk.get("kty")
    crv = jwk.get("crv")
    if kty != "OKP" or crv != "ML-DSA-65":
        raise RCANSignatureError(
            f"Expected OKP/ML-DSA-65 JWK, got kty={kty!r} crv={crv!r}"
        )
    x = jwk.get("x")
    if not x:
        raise RCANSignatureError("JWK missing 'x' field (public key)")
    try:
        pk_bytes = base64.urlsafe_b64decode(x + "==")
    except Exception as exc:
        raise RCANSignatureError(f"Invalid base64url in JWK 'x': {exc}") from exc

    kid = jwk.get("kid") or hashlib.sha256(pk_bytes).hexdigest()[:8]
    return MlDsaKeyPair(key_id=kid, public_key_bytes=pk_bytes, _secret_key=None)


__all__ = [
    "ML_DSA_ALG",
    "HYBRID_ALG",
    "PQC_HYBRID_V1",
    "ML_DSA_PK_BYTES",
    "ML_DSA_SK_BYTES",
    "ML_DSA_SIG_BYTES",
    "ML_DSA_SEED_BYTES",
    "MlDsaKeyPair",
    "HybridSignature",
    "generate_ml_dsa_keypair",
    "sign_ml_dsa",
    "verify_ml_dsa",
    "sign_hybrid",
    "verify_hybrid",
    "sign_pqc_hybrid_v1",
    "verify_pqc_hybrid_v1",
    "encode_public_key_jwk",
    "decode_public_key_jwk",
]
