"""Message signing v1: shared rcan-spec vectors plus round trips."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519

from rcan.crypto import generate_ml_dsa_keypair
from rcan.message_signing import (
    message_signing_input,
    pq_kid_for,
    sign_message_v1,
    verify_message_v1,
)

FIXTURE = json.loads(
    (Path(__file__).parent / "fixtures" / "message-signing-v1.json").read_text(
        encoding="utf-8"
    )
)
PQ_PUB = base64.b64decode(FIXTURE["test_keys"]["ml_dsa_65_public_key_base64"])
ED_PUB = base64.b64decode(FIXTURE["test_keys"]["ed25519_public_key_base64"])


def test_fixture_pq_kid_derivation():
    assert pq_kid_for(PQ_PUB) == FIXTURE["test_keys"]["pq_kid"]


@pytest.mark.parametrize(
    "case", FIXTURE["signing_input_cases"], ids=lambda c: c["name"]
)
def test_signing_input_vectors(case):
    got = message_signing_input(case["message"])
    assert base64.b64encode(got).decode() == case["expected_signing_input_base64"]
    assert hashlib.sha256(got).hexdigest() == case["expected_signing_input_sha256"]


@pytest.mark.parametrize("case", FIXTURE["signature_cases"], ids=lambda c: c["name"])
def test_signature_vectors(case):
    assert verify_message_v1(case["message"], PQ_PUB) is case["expected_valid"]


def test_expected_ed25519_key_is_enforced():
    valid = next(c for c in FIXTURE["signature_cases"] if c["name"] == "valid_full")[
        "message"
    ]
    assert verify_message_v1(valid, PQ_PUB, expected_ed25519_public=ED_PUB)
    assert not verify_message_v1(valid, PQ_PUB, expected_ed25519_public=b"\x00" * 32)


@pytest.fixture
def keys():
    sk = ed25519.Ed25519PrivateKey.generate()
    return (
        generate_ml_dsa_keypair(),
        sk.private_bytes_raw(),
        sk.public_key().public_bytes_raw(),
    )


def _msg():
    return {
        "rcan": "3.0",
        "msg_id": "m-1",
        "timestamp": 1764374400,
        "cmd": "move_joint",
        "target": "rcan://robotregistryfoundation.org/x/arm/v1/u1",
        "params": {"joint": "elbow_flex", "target_rad": 0.25},
        "scope": "control",
        "loa": 2,
    }


def test_round_trip_and_tamper(keys):
    kp, sec, pub = keys
    signed = sign_message_v1(_msg(), kp, ed25519_secret=sec, ed25519_public=pub)
    assert "pq_signing_pub" not in signed
    assert signed["pq_kid"] == pq_kid_for(kp.public_key_bytes)
    assert verify_message_v1(signed, kp.public_key_bytes, expected_ed25519_public=pub)
    for field, value in (("scope", "admin"), ("loa", 3), ("cmd", "estop_clear")):
        bad = copy.deepcopy(signed)
        bad[field] = value
        assert not verify_message_v1(bad, kp.public_key_bytes)


def test_survives_json_round_trip(keys):
    kp, sec, pub = keys
    signed = sign_message_v1(_msg(), kp, ed25519_secret=sec, ed25519_public=pub)
    received = json.loads(json.dumps(signed))
    assert verify_message_v1(received, kp.public_key_bytes)


def test_embedded_public_key_must_match(keys):
    kp, sec, pub = keys
    signed = sign_message_v1(
        _msg(), kp, ed25519_secret=sec, ed25519_public=pub, include_public_key=True
    )
    assert verify_message_v1(signed, kp.public_key_bytes)
    other = generate_ml_dsa_keypair()
    assert not verify_message_v1(signed, other.public_key_bytes)


def test_wrong_key_and_garbage(keys):
    kp, sec, pub = keys
    signed = sign_message_v1(_msg(), kp, ed25519_secret=sec, ed25519_public=pub)
    assert not verify_message_v1(signed, generate_ml_dsa_keypair().public_key_bytes)
    assert not verify_message_v1({}, kp.public_key_bytes)
    assert not verify_message_v1({"sig": "x", "pq_kid": "y"}, kp.public_key_bytes)
    broken = copy.deepcopy(signed)
    broken["sig"]["ml_dsa"] = "not base64!!"
    assert not verify_message_v1(broken, kp.public_key_bytes)


def test_signs_rcan_message_to_dict(keys):
    from rcan import RCANMessage

    kp, sec, pub = keys
    msg = RCANMessage(
        cmd="move_forward",
        target="rcan://robotregistryfoundation.org/x/arm/v1/u1",
        params={"d": 1},
    )
    signed = sign_message_v1(msg, kp, ed25519_secret=sec, ed25519_public=pub)
    assert signed["msg_id"] == msg.msg_id
    assert verify_message_v1(json.loads(json.dumps(signed)), kp.public_key_bytes)
