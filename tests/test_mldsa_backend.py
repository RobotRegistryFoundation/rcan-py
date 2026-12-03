"""ML-DSA-65 backend: pyca cryptography (seed keys) with a dilithium-py
fallback for legacy expanded keys. Wire format must not change."""

from __future__ import annotations

import base64
import hashlib
import json
import sys
from pathlib import Path

import pytest

pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")
dilithium = pytest.importorskip("dilithium_py.ml_dsa")
ML_DSA_65 = dilithium.ML_DSA_65

from cryptography.hazmat.primitives.asymmetric import ed25519

import rcan.crypto as rc
from rcan.crypto import (
    ML_DSA_PK_BYTES,
    ML_DSA_SEED_BYTES,
    ML_DSA_SIG_BYTES,
    ML_DSA_SK_BYTES,
    MlDsaKeyPair,
    generate_ml_dsa_keypair,
    sign_hybrid,
    sign_ml_dsa,
    verify_hybrid,
    verify_ml_dsa,
)
from rcan.exceptions import RCANSignatureError
from rcan.hybrid import sign_body, verify_body
from rcan.message_signing import sign_message_v1, verify_message_v1
from rcan.signing import MLDSAKeyPair

FIXTURE = json.loads(
    (Path(__file__).parent / "fixtures" / "message-signing-v1.json").read_text()
)
MSG = b"rcan pyca backend interop"


def _legacy_keypair() -> MlDsaKeyPair:
    pk, sk = ML_DSA_65.keygen()
    return MlDsaKeyPair(
        key_id=hashlib.sha256(pk).hexdigest()[:8], public_key_bytes=pk, _secret_key=sk
    )


@pytest.fixture
def no_dilithium(monkeypatch):
    """Make `import dilithium_py...` fail for the duration of a test."""
    monkeypatch.setitem(sys.modules, "dilithium_py", None)
    monkeypatch.setitem(sys.modules, "dilithium_py.ml_dsa", None)


# --- interop -----------------------------------------------------------------


def test_pyca_signature_verifies_with_dilithium_py():
    kp = generate_ml_dsa_keypair()
    sig = sign_ml_dsa(kp, MSG)
    assert len(sig) == ML_DSA_SIG_BYTES
    assert ML_DSA_65.verify(kp.public_key_bytes, MSG, sig) is True
    assert ML_DSA_65.verify(kp.public_key_bytes, MSG + b"x", sig) is False


def test_dilithium_py_signature_verifies_with_pyca():
    pk, sk = ML_DSA_65.keygen()
    sig = ML_DSA_65.sign(sk, MSG)
    verify_ml_dsa(pk, MSG, sig)  # pyca path
    with pytest.raises(RCANSignatureError):
        verify_ml_dsa(pk, MSG + b"x", sig)


def test_same_seed_same_public_key_in_both_backends():
    seed = bytes(range(32))
    pyca_pk = MlDsaKeyPair.from_seed(seed).public_key_bytes
    dpy_pk, _ = ML_DSA_65.key_derive(seed)
    assert pyca_pk == dpy_pk


def test_spec_fixture_seed_derives_published_public_key():
    tk = FIXTURE["test_keys"]
    seed = hashlib.sha256(tk["ml_dsa_65_seed_label"].encode()).digest()
    kp = MlDsaKeyPair.from_seed(seed)
    assert kp.public_key_bytes == base64.b64decode(tk["ml_dsa_65_public_key_base64"])
    assert kp.key_id == tk["pq_kid"]


def test_spec_fixture_keys_sign_message_v1_round_trip():
    tk = FIXTURE["test_keys"]
    kp = MlDsaKeyPair.from_seed(
        hashlib.sha256(tk["ml_dsa_65_seed_label"].encode()).digest()
    )
    ed = ed25519.Ed25519PrivateKey.from_private_bytes(
        hashlib.sha256(tk["ed25519_seed_label"].encode()).digest()
    )
    ed_pub = ed.public_key().public_bytes_raw()
    assert ed_pub == base64.b64decode(tk["ed25519_public_key_base64"])
    signed = sign_message_v1(
        {"rcan": "3.0", "msg_id": "m-1", "cmd": "stop"},
        kp,
        ed25519_secret=ed.private_bytes_raw(),
        ed25519_public=ed_pub,
    )
    assert signed["pq_kid"] == tk["pq_kid"]
    assert verify_message_v1(signed, kp.public_key_bytes, expected_ed25519_public=ed_pub)


# --- seed keys and key file JSON ----------------------------------------------


def test_generated_key_is_seed_based():
    kp = generate_ml_dsa_keypair()
    assert len(kp.public_key_bytes) == ML_DSA_PK_BYTES
    assert kp.seed is not None and len(kp.seed) == ML_DSA_SEED_BYTES
    assert kp._secret_key is None
    assert kp.has_private_key and not kp.is_legacy
    assert kp.key_id == hashlib.sha256(kp.public_key_bytes).hexdigest()[:8]
    assert base64.b64encode(kp.seed).decode() not in repr(kp)


def test_seed_key_round_trips_through_key_file_json():
    ed = ed25519.Ed25519PrivateKey.generate()
    kp = generate_ml_dsa_keypair()
    key_file = {
        "ed25519": {
            "pub": base64.b64encode(ed.public_key().public_bytes_raw()).decode(),
            "sec": base64.b64encode(ed.private_bytes_raw()).decode(),
        },
        "ml_dsa": kp.to_json_dict(),
        "pq_kid": kp.key_id,
    }
    assert set(key_file["ml_dsa"]) == {"pub", "seed"}
    loaded_file = json.loads(json.dumps(key_file))
    loaded = MlDsaKeyPair.from_json_dict(loaded_file["ml_dsa"])
    assert loaded.public_key_bytes == kp.public_key_bytes
    assert loaded.seed == kp.seed
    assert loaded.key_id == loaded_file["pq_kid"]
    verify_ml_dsa(kp.public_key_bytes, MSG, sign_ml_dsa(loaded, MSG))


def test_key_file_seed_without_pub_derives_pub():
    kp = generate_ml_dsa_keypair()
    loaded = MlDsaKeyPair.from_json_dict({"seed": kp.to_json_dict()["seed"]})
    assert loaded.public_key_bytes == kp.public_key_bytes


def test_key_file_rejects_pub_that_does_not_match_seed():
    a, b = generate_ml_dsa_keypair(), generate_ml_dsa_keypair()
    bad = {"pub": a.to_json_dict()["pub"], "seed": b.to_json_dict()["seed"]}
    with pytest.raises(RCANSignatureError, match="does not match"):
        MlDsaKeyPair.from_json_dict(bad)


def test_key_file_rejects_bad_entries():
    with pytest.raises(RCANSignatureError):
        MlDsaKeyPair.from_json_dict({})
    with pytest.raises(RCANSignatureError):
        MlDsaKeyPair.from_json_dict({"pub": "not base64!!"})
    with pytest.raises(RCANSignatureError):
        MlDsaKeyPair.from_seed(b"\x00" * 31)


def test_public_only_key_file_entry():
    kp = generate_ml_dsa_keypair()
    pub_only = MlDsaKeyPair.from_json_dict({"pub": kp.to_json_dict()["pub"]})
    assert not pub_only.has_private_key
    assert pub_only.to_json_dict() == {"pub": kp.to_json_dict()["pub"]}
    with pytest.raises(RCANSignatureError):
        sign_ml_dsa(pub_only, MSG)


def test_signing_mldsakeypair_file_round_trip(tmp_path):
    kp = MLDSAKeyPair.generate()
    path = tmp_path / "op.key"
    kp.save(path)
    assert len(path.read_bytes()) == 4 + 2 + ML_DSA_PK_BYTES + ML_DSA_SEED_BYTES
    loaded = MLDSAKeyPair.load(path)
    assert loaded._seed == kp._seed and loaded._secret_key is None
    loaded.verify_bytes(MSG, loaded.sign_bytes(MSG))


# --- legacy expanded keys -------------------------------------------------------


def test_legacy_expanded_key_signs_via_fallback():
    kp = _legacy_keypair()
    assert kp.is_legacy and kp.seed is None
    assert len(kp._secret_key) == ML_DSA_SK_BYTES
    sig = sign_ml_dsa(kp, MSG)
    verify_ml_dsa(kp.public_key_bytes, MSG, sig)  # verified by pyca


def test_legacy_key_file_entry_with_sec_still_signs():
    legacy = _legacy_keypair()
    entry = {
        "pub": base64.b64encode(legacy.public_key_bytes).decode(),
        "sec": base64.b64encode(legacy._secret_key).decode(),
    }
    kp = MlDsaKeyPair.from_json_dict(json.loads(json.dumps(entry)))
    assert kp.is_legacy
    assert kp.to_json_dict() == entry
    verify_ml_dsa(kp.public_key_bytes, MSG, sign_ml_dsa(kp, MSG))


def test_legacy_signing_mldsakeypair_file_still_loads_and_signs(tmp_path):
    pk, sk = ML_DSA_65.keygen()
    path = tmp_path / "legacy.key"
    path.write_bytes(b"MLDS" + len(pk).to_bytes(2, "big") + pk + sk)
    loaded = MLDSAKeyPair.load(path)
    assert loaded._secret_key == sk and loaded._seed is None
    loaded.verify_bytes(MSG, loaded.sign_bytes(MSG))


def test_legacy_key_without_dilithium_says_rotate(no_dilithium):
    kp = _legacy_keypair()
    with pytest.raises(ImportError, match="rotate"):
        sign_ml_dsa(kp, MSG)


def test_seed_key_needs_no_dilithium(no_dilithium):
    kp = generate_ml_dsa_keypair()
    verify_ml_dsa(kp.public_key_bytes, MSG, sign_ml_dsa(kp, MSG))


def test_verify_falls_back_to_dilithium_when_pyca_lacks_mldsa(monkeypatch):
    kp = generate_ml_dsa_keypair()
    sig = sign_ml_dsa(kp, MSG)

    def _no_pyca():
        raise ImportError("no mldsa in this cryptography")

    monkeypatch.setattr(rc, "_require_pyca_mldsa", _no_pyca)
    verify_ml_dsa(kp.public_key_bytes, MSG, sig)
    with pytest.raises(RCANSignatureError):
        verify_ml_dsa(kp.public_key_bytes, MSG + b"x", sig)


def test_malformed_public_key_or_signature_is_rejected():
    kp = generate_ml_dsa_keypair()
    sig = sign_ml_dsa(kp, MSG)
    with pytest.raises(RCANSignatureError):
        verify_ml_dsa(b"\x00" * 10, MSG, sig)
    with pytest.raises(RCANSignatureError):
        verify_ml_dsa(kp.public_key_bytes, MSG, sig[:-1])


# --- hybrid layers on the new backend ---------------------------------------------


@pytest.mark.parametrize("make", [generate_ml_dsa_keypair, _legacy_keypair])
def test_hybrid_body_round_trip_both_key_kinds(make):
    kp = make()
    ed = ed25519.Ed25519PrivateKey.generate()
    signed = sign_body(
        kp,
        {"rrn": "RRN-000000000001", "name": "bob"},
        ed25519_secret=ed.private_bytes_raw(),
        ed25519_public=ed.public_key().public_bytes_raw(),
    )
    assert verify_body(signed, kp.public_key_bytes)
    # The ML-DSA half verifies under dilithium-py too: wire format unchanged.
    from rcan.encoding import canonical_json

    rest = {k: v for k, v in signed.items() if k != "sig"}
    assert ML_DSA_65.verify(
        kp.public_key_bytes,
        canonical_json(rest),
        base64.b64decode(signed["sig"]["ml_dsa"]),
    )


def test_sign_hybrid_verify_hybrid_seed_key():
    kp = generate_ml_dsa_keypair()
    ed = ed25519.Ed25519PrivateKey.generate()
    hs = sign_hybrid(kp, ed.private_bytes_raw(), MSG)
    verify_hybrid(kp.public_key_bytes, ed.public_key().public_bytes_raw(), MSG, hs)


# --- pqc-hybrid-v1 combined string (detached slots, RURI ?sig=) -------------------


def _ed():
    ed = ed25519.Ed25519PrivateKey.generate()
    return ed.private_bytes_raw(), ed.public_key().public_bytes_raw()


def test_pqc_hybrid_v1_string_round_trip_and_halves():
    from rcan.crypto import sign_pqc_hybrid_v1, verify_pqc_hybrid_v1

    kp = generate_ml_dsa_keypair()
    ed_sec, ed_pub = _ed()
    s = sign_pqc_hybrid_v1(kp, ed_sec, MSG)
    prefix, ed_part, ml_part = s.split(".")
    assert prefix == "pqc-hybrid-v1" and "=" not in s
    verify_pqc_hybrid_v1(s, kp.public_key_bytes, ed_pub, MSG)
    # ML-DSA half is a plain FIPS 204 signature: dilithium-py accepts it.
    ml_sig = base64.urlsafe_b64decode(ml_part + "=" * (-len(ml_part) % 4))
    assert ML_DSA_65.verify(kp.public_key_bytes, MSG, ml_sig)
    for bad in (
        f"pqc-hybrid-v1.{ed_part}.",  # stripped PQ half
        f"pqc-hybrid-v1.{ed_part}",
        ed_part,  # bare legacy Ed25519 sig
        f"pqc-hybrid-v1.{ed_part}.{ml_part[:-4]}AAAA",
    ):
        with pytest.raises(RCANSignatureError):
            verify_pqc_hybrid_v1(bad, kp.public_key_bytes, ed_pub, MSG)
    with pytest.raises(RCANSignatureError):
        verify_pqc_hybrid_v1(s, kp.public_key_bytes, ed_pub, MSG + b"x")


def test_ruri_sign_hybrid():
    from rcan import RobotURI
    from rcan.exceptions import RCANAddressError

    uri = RobotURI.build(manufacturer="acme", model="arm", version="v2", device_id="u1")
    kp = generate_ml_dsa_keypair()
    ed_sec, ed_pub = _ed()
    signed = uri.sign_hybrid(kp, ed_sec)
    parsed, sig = RobotURI.parse_signed(signed)
    assert sig.startswith("pqc-hybrid-v1.")
    assert parsed.verify_sig_hybrid(sig, kp.public_key_bytes, ed_pub)
    ed_only = uri.sign(ed_sec).split("?sig=")[1]
    with pytest.raises(RCANAddressError):
        parsed.verify_sig_hybrid(ed_only, kp.public_key_bytes, ed_pub)
