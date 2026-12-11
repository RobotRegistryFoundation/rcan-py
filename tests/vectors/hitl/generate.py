"""Regenerate tests/vectors/hitl/hitl-v1.json.

    python tests/vectors/hitl/generate.py

Everything in the file is deterministic except the ML-DSA-65 signature
halves: pyca signs in hedged (randomized) mode, so a regeneration changes
those bytes. They still verify, and that is all a consumer may check. The
Ed25519 halves, canonical bytes, signing inputs and thought ids are exact and
must be reproduced byte for byte.

The keys come from published labels (seed = SHA-256 of the label). They are
TEST KEYS ONLY. Never trust them anywhere but these vectors.
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any

from rcan.encoding import canonical_json
from rcan.hitl import (
    CLOCK_SKEW_S,
    DEFAULT_MAX_AGE_S,
    DEFAULT_REQUIRES_AUTH_FROM_ROLE,
    ESTOP_ATTEST_VALID_S,
    KEY_STORAGE_KEYCHAIN_BIOMETRIC,
    MOVE_MAX_AGE_S,
    THOUGHT_ID_PREFIX,
    TOOL_AUTONOMY_LEASE,
    TOOL_ESTOP_ATTEST,
    TOOL_PLAN_EXECUTE,
    TOOL_TRUST_PROMOTE,
    HybridKey,
    action_scope,
    APPROVER_PURPOSE,
    approver_entry,
    build_authorize,
    build_estop_attestation_pending,
    build_pending_auth,
    envelope_from_pending,
    estop_statement,
    invoke_thought_id,
    plan_tool_args,
    promote_tool_args,
)
from rcan.message_signing import message_signing_input

OUT = Path(__file__).with_name("hitl-v1.json")

LABELS = {
    "approver_ml_dsa": "rcan hitl v1 TEST approver ml-dsa-65 seed (never use for real signing)",
    "approver_ed25519": "rcan hitl v1 TEST approver ed25519 seed (never use for real signing)",
    "cell_ml_dsa": "rcan hitl v1 TEST cell ml-dsa-65 seed (never use for real signing)",
    "cell_ed25519": "rcan hitl v1 TEST cell ed25519 seed (never use for real signing)",
    "stranger_ml_dsa": "rcan hitl v1 TEST stranger ml-dsa-65 seed (never use for real signing)",
    "stranger_ed25519": "rcan hitl v1 TEST stranger ed25519 seed (never use for real signing)",
}

RURI = "rcan://local.rcan/generic/so-arm101/0000000b"
ROBOT_ID = "RRN-000000000011"
PRINCIPAL = "approver-1"
SESSION = "gate-held-0000000000000001"
T0 = 1_765_400_000_000  # fixed epoch ms for every vector


def seed(label: str) -> bytes:
    return hashlib.sha256(label.encode("utf-8")).digest()


def key(prefix: str) -> HybridKey:
    return HybridKey.from_seeds(seed(LABELS[f"{prefix}_ml_dsa"]), seed(LABELS[f"{prefix}_ed25519"]))


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def key_entry(prefix: str, k: HybridKey) -> dict[str, Any]:
    return {
        "ml_dsa_65_seed_label": LABELS[f"{prefix}_ml_dsa"],
        "ed25519_seed_label": LABELS[f"{prefix}_ed25519"],
        "seed_derivation": "seed = SHA-256(UTF-8 label); ML-DSA-65 KeyGen_internal(seed) (FIPS 204, 32-byte xi); Ed25519 private key = seed (RFC 8032)",
        "ml_dsa_65_public_key_base64": b64(k.ml_dsa_public),
        "pq_kid": k.pq_kid,
        "pq_pub_sha256": k.pq_pub_sha256,
        "ed25519_public_key_base64": b64(k.ed25519_public),
    }


def thought_case(name: str, preimage: dict[str, Any], note: str = "") -> dict[str, Any]:
    bound = {k: preimage.get(k) for k in ("msg_id", "ruri", "scope", "tool_name", "tool_args")}
    if bound["tool_args"] is None:
        bound["tool_args"] = {}
    raw = canonical_json(bound)
    case = {
        "name": name,
        "envelope": preimage,
        "canonical_preimage_utf8": raw.decode("utf-8"),
        "canonical_preimage_base64": b64(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "thought_id": invoke_thought_id(preimage),
    }
    if note:
        case["note"] = note
    return case


def signed_case(name: str, message: dict[str, Any], signer: str, k: HybridKey) -> dict[str, Any]:
    signed = k.sign(message)
    si = message_signing_input(signed)
    return {
        "name": name,
        "signer": signer,
        "message": signed,
        "signing_input_base64": b64(si),
        "signing_input_sha256": hashlib.sha256(si).hexdigest(),
        "expected_ed25519_signature_base64": signed["sig"]["ed25519"],
    }


def main() -> None:
    approver, cell, stranger = key("approver"), key("cell"), key("stranger")
    entry = approver_entry(PRINCIPAL, approver, key_storage=KEY_STORAGE_KEYCHAIN_BIOMETRIC)

    # --- E-stop attestation -------------------------------------------------
    estop_pending = build_estop_attestation_pending(
        ruri=RURI,
        stop_device_id="estop-main",
        auth_qr_session_id="authqr-0001",
        session_token=SESSION,
        timestamp_ms=T0,
        message_id="11111111-1111-4111-8111-111111111111",
        command_message_id="11111111-1111-4111-8111-11111111aaaa",
    )
    estop_auth = build_authorize(
        ruri=RURI, thought_id=estop_pending["thought_id"], principal_id=PRINCIPAL,
        timestamp_ms=T0 + 5_000, message_id="22222222-2222-4222-8222-222222222222",
    )

    # --- one real move ------------------------------------------------------
    plan = {"goal": "pick the red block", "steps": [{"name": "approach", "target_xyz_m": [0.2, 0.0, 0.1], "velocity_mps": 0.15}]}
    plan_bytes = json.dumps(plan, sort_keys=True, separators=(",", ":")).encode("utf-8")
    plan_hash = hashlib.sha256(plan_bytes).hexdigest()
    move_args = plan_tool_args(
        plan_hash=plan_hash, robot_id=ROBOT_ID, trust_tier="L1_ATOMIC_ASSIST",
        robot_md_sha256="a" * 64, envelope_sha256="b" * 64,
        estop_attest_id=estop_auth["message_id"],
    )
    move_pending = build_pending_auth(
        ruri=RURI, tool_name=TOOL_PLAN_EXECUTE, tool_args=move_args,
        proposer_id="agent:example/model-1", model_id="example/model-1", confidence=0.8,
        session_token=SESSION,
        display={"plan": plan, "card": {"title": "Pick the red block", "clearance_mm": 42}},
        timestamp_ms=T0 + 60_000,
        message_id="33333333-3333-4333-8333-333333333333",
        command_message_id="33333333-3333-4333-8333-33333333aaaa",
    )
    move_auth = build_authorize(
        ruri=RURI, thought_id=move_pending["thought_id"], principal_id=PRINCIPAL,
        timestamp_ms=T0 + 70_000, message_id="44444444-4444-4444-8444-444444444444",
    )
    move_auth_old = build_authorize(
        ruri=RURI, thought_id=move_pending["thought_id"], principal_id=PRINCIPAL,
        timestamp_ms=T0 + 59_000, message_id="44444444-4444-4444-8444-4444444400ff",
    )
    move_reject = build_authorize(
        ruri=RURI, thought_id=move_pending["thought_id"], principal_id=PRINCIPAL, approve=False,
        timestamp_ms=T0 + 70_000, message_id="55555555-5555-4555-8555-555555555555",
    )

    # --- promotion with arming ---------------------------------------------
    promote_args = promote_tool_args(
        robot_id=ROBOT_ID, from_tier="L0_OBSERVE", to_tier="L1_ATOMIC_ASSIST", arm=True,
        evidence_audit_hashes=["c" * 64], estop_attest_id=estop_auth["message_id"],
        auth_qr_session_id="authqr-0002",
    )
    promote_pending = build_pending_auth(
        ruri=RURI, tool_name=TOOL_TRUST_PROMOTE, tool_args=promote_args,
        proposer_id="agent:example/model-1", model_id="example/model-1", confidence=1.0,
        session_token=SESSION, timestamp_ms=T0 + 20_000,
        message_id="66666666-6666-4666-8666-666666666666",
        command_message_id="66666666-6666-4666-8666-66666666aaaa",
    )
    promote_auth = build_authorize(
        ruri=RURI, thought_id=promote_pending["thought_id"], principal_id=PRINCIPAL,
        timestamp_ms=T0 + 30_000, message_id="77777777-7777-4777-8777-777777777777",
    )

    # --- full-auto lease (rcan-spec P7 autonomy.lease) ------------------------
    # tool_args are exactly the rcan-spec fixture's lease preimage, so the
    # thought_id case below is byte-for-byte the spec's.
    lease_args = {
        "robot_id": ROBOT_ID,
        "from_tier": "L2_SUPERVISED_CHAIN",
        "to_tier": "L3_AUTONOMOUS_FROZEN",
        "robot_md_sha256": "a" * 64,
        "envelope_sha256": "b" * 64,
        "frozen_skill_hashes": ["d" * 64, "e" * 64],
        "lease_minutes": 60,
        "heartbeat_timeout_s": 30,
        "heartbeat_ed25519_pub": "x0j/dDgBfZrYzj3EqV6lwvOS/mDa8eyIn5wI5G8LLO0=",
        "heartbeat_device_id": "phone-1",
        "approver_principal_id": PRINCIPAL,
        "estop_attest_id": "22222222-2222-4222-8222-222222222222",
        "evidence_audit_hashes": [c * 64 for c in "12345"],
    }
    lease_pending = build_pending_auth(
        ruri=RURI, tool_name=TOOL_AUTONOMY_LEASE, tool_args=lease_args,
        proposer_id="agent:example/model-1", model_id="example/model-1", confidence=1.0,
        session_token=SESSION, timestamp_ms=T0 + 100_000,
        message_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        command_message_id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaa0001",
    )
    lease_auth = build_authorize(
        ruri=RURI, thought_id=lease_pending["thought_id"], principal_id=PRINCIPAL,
        timestamp_ms=T0 + 105_000, message_id="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
    )
    lease_auth_old = build_authorize(
        ruri=RURI, thought_id=lease_pending["thought_id"], principal_id=PRINCIPAL,
        timestamp_ms=T0 + 95_000, message_id="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbb00ff",
    )

    signed = [
        signed_case("estop_attest_pending", estop_pending, "cell", cell),
        signed_case("estop_attest_authorize", estop_auth, "approver", approver),
        signed_case("plan_execute_pending", move_pending, "cell", cell),
        signed_case("plan_execute_authorize", move_auth, "approver", approver),
        signed_case("plan_execute_authorize_old", move_auth_old, "approver", approver),
        signed_case("plan_execute_reject", move_reject, "approver", approver),
        signed_case("trust_promote_pending", promote_pending, "cell", cell),
        signed_case("trust_promote_authorize", promote_auth, "approver", approver),
        signed_case("stranger_authorize", move_auth, "stranger", stranger),
        signed_case("autonomy_lease_pending", lease_pending, "cell", cell),
        signed_case("autonomy_lease_authorize", lease_auth, "approver", approver),
        signed_case("autonomy_lease_authorize_old", lease_auth_old, "approver", approver),
    ]
    by_name = {c["name"]: c["message"] for c in signed}

    def verdict(name: str, auth: str, pending: str, now_ms: int, accepted: bool, reason: str = "",
                current_tool_args: dict[str, Any] | None = None, spent_before: list[str] | None = None) -> dict[str, Any]:
        c: dict[str, Any] = {"name": name, "authorization": auth, "pending": pending, "now_ms": now_ms,
                             "expect_accepted": accepted}
        if reason:
            c["expect_reason_contains"] = reason
        if current_tool_args is not None:
            c["current_tool_args"] = current_tool_args
        if spent_before:
            c["spent_before"] = spent_before
        return c

    demoted = {**move_args, "trust_tier": "L0_OBSERVE"}
    rehashed = {**move_args, "robot_md_sha256": "d" * 64}
    verdicts = [
        verdict("move_fresh", "plan_execute_authorize", "plan_execute_pending", T0 + 75_000, True),
        verdict("move_after_pending_expired", "plan_execute_authorize", "plan_execute_pending", T0 + 90_001, False,
                "pending item has expired"),
        verdict("move_older_than_30s", "plan_execute_authorize_old", "plan_execute_pending", T0 + 89_500, False,
                "older than 30 s"),
        verdict("move_reject", "plan_execute_reject", "plan_execute_pending", T0 + 75_000, False, "REJECT"),
        verdict("move_stranger", "stranger_authorize", "plan_execute_pending", T0 + 75_000, False, "hitl_approvers"),
        verdict("move_after_demotion", "plan_execute_authorize", "plan_execute_pending", T0 + 75_000, False,
                "thought_id", current_tool_args=demoted),
        verdict("move_after_manifest_change", "plan_execute_authorize", "plan_execute_pending", T0 + 75_000, False,
                "thought_id", current_tool_args=rehashed),
        verdict("move_replayed", "plan_execute_authorize", "plan_execute_pending", T0 + 75_000, False,
                "already used", spent_before=["plan_execute_authorize"]),
        verdict("attestation_spent_as_move", "estop_attest_authorize", "plan_execute_pending", T0 + 75_000, False,
                "thought_id"),
        verdict("promote_fresh", "trust_promote_authorize", "trust_promote_pending", T0 + 31_000, True),
        verdict("estop_attest_fresh", "estop_attest_authorize", "estop_attest_pending", T0 + 6_000, True),
        verdict("lease_fresh", "autonomy_lease_authorize", "autonomy_lease_pending", T0 + 110_000, True),
        verdict("lease_older_than_30s", "autonomy_lease_authorize_old", "autonomy_lease_pending", T0 + 126_000,
                False, "older than 30 s"),
    ]
    assert lease_pending["original_command"]["scope"] == "admin"
    assert lease_pending["expires_at_ms"] == T0 + 100_000 + int(MOVE_MAX_AGE_S * 1000)
    # The PENDING_AUTH (issued T0+60 s) lives 30 s; keep the verdicts honest if constants change.
    assert move_pending["expires_at_ms"] == T0 + 60_000 + int(MOVE_MAX_AGE_S * 1000)

    doc = {
        "format": "rcan-hitl-vectors/1",
        "status": "Draft. AUTHORIZE (45) and PENDING_AUTH (10) are standard RCAN messages; the tool names "
                  "trust.promote and safety.estop_attest are conventions proposed to rcan-spec, not yet standard.",
        "description": "Cross-language vectors for rcan.hitl: thought_id binding (RFC 8785 canonical JSON, "
                       "SHA-256), PENDING_AUTH and AUTHORIZE under RCAN message-signing v1, and gate verdicts.",
        "regenerate": "python tests/vectors/hitl/generate.py (ML-DSA-65 halves are hedged and change; everything else is exact)",
        "safety_note": "Software checks only: 0 PL/SIL. Nothing here replaces a hardwired ISO 13850 emergency stop. "
                       "A software hold never needs an AUTHORIZE.",
        "constants": {
            "thought_id_prefix": THOUGHT_ID_PREFIX,
            "move_max_age_s": MOVE_MAX_AGE_S,
            "default_max_age_s": DEFAULT_MAX_AGE_S,
            "clock_skew_s": CLOCK_SKEW_S,
            "estop_attest_valid_s": ESTOP_ATTEST_VALID_S,
            "requires_auth_from_role": DEFAULT_REQUIRES_AUTH_FROM_ROLE,
            "scopes": {t: action_scope(t) for t in (TOOL_PLAN_EXECUTE, TOOL_TRUST_PROMOTE, TOOL_ESTOP_ATTEST,
                                                    TOOL_AUTONOMY_LEASE)},
            "approver_purpose": APPROVER_PURPOSE,
            "estop_statement_v1_example": estop_statement("estop-main", "1"),
        },
        "test_keys": {
            "warning": "TEST KEYS from published labels. Never trust them outside these vectors.",
            "approver": key_entry("approver", approver),
            "cell": key_entry("cell", cell),
            "stranger": key_entry("stranger", stranger),
        },
        "manifest_safety": {"hitl_approvers": [entry]},
        "manifest_safety_refused": [
            {"name": "purpose_not_hitl_approver",
             "manifest_safety": {"hitl_approvers": [{**entry, "purpose": "robot_identity"}]},
             "expect_error_contains": "purpose",
             "note": "P3: a verifier MUST NOT accept a key whose purpose is anything but hitl_approver"},
        ],
        "thought_id_cases": [
            thought_case("plan_execute", envelope_from_pending(move_pending)),
            thought_case("trust_promote", envelope_from_pending(promote_pending)),
            thought_case("estop_attest", envelope_from_pending(estop_pending)),
            thought_case("gateway_invoke_absent_tool_args",
                         {"msg_id": "88888888-8888-4888-8888-888888888888", "ruri": RURI,
                          "scope": "MANIPULATE", "tool_name": "arm.home"},
                         "absent tool_args hash as {}; absent members as null"),
            thought_case("autonomy_lease",
                         {"msg_id": "99999999-9999-4999-8999-999999999999", "ruri": RURI, "scope": "admin",
                          "tool_name": TOOL_AUTONOMY_LEASE, "tool_args": lease_args},
                         "same preimage as rcan-spec fixtures/hitl-approval preimage_cases autonomy_lease"),
            thought_case("numbers_and_unicode",
                         {"msg_id": "99999999-9999-4999-8999-999999999999", "ruri": RURI, "scope": "control",
                          "tool_name": "x.canonicalization",
                          "tool_args": {"speed": 50.0, "ratio": 0.1, "big": 9007199254740991,
                                        "label": "café ☃", "nested": {"b": [1, 2.5], "a": None}}},
                         "50.0 is written 50; non-ASCII as raw UTF-8; keys sorted by UTF-16 code units"),
        ],
        "plan_bytes": {
            "canonical_plan_bytes_base64": b64(plan_bytes),
            "plan_hash": plan_hash,
            "note": "A client hashes these exact bytes and draws the card from them; it never re-serializes.",
        },
        "signed_messages": signed,
        "verdicts": verdicts,
    }
    # sanity: every referenced message exists
    for v in verdicts:
        assert v["authorization"] in by_name and v["pending"] in by_name
    OUT.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
