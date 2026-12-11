"""rcan.hitl: PENDING_AUTH / AUTHORIZE builders, the binding, the verifier,
single use across restarts, and the committed cross-language vectors."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import time
import uuid
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

from rcan.encoding import canonical_json  # noqa: E402
from rcan.hitl import (  # noqa: E402
    DEFAULT_MAX_AGE_S,
    KEY_STORAGE_KEYCHAIN_BIOMETRIC,
    MOVE_MAX_AGE_S,
    SPENT_RECORD_KIND,
    APPROVER_PURPOSE,
    TOOL_AUTONOMY_LEASE,
    TOOL_ESTOP_ATTEST,
    TOOL_PLAN_EXECUTE,
    TOOL_TRUST_PROMOTE,
    Approver,
    action_scope,
    HybridKey,
    JsonlSpentJournal,
    SpentApprovals,
    SpentJournalError,
    approver_entry,
    approvers_from_manifest,
    build_authorize,
    build_command,
    build_estop_attestation_pending,
    build_pending_auth,
    consume_authorization,
    envelope_from_pending,
    estop_statement,
    invoke_thought_id,
    max_age_for,
    plan_bytes_match,
    plan_tool_args,
    promote_tool_args,
    unsigned_view,
    verify_against_pending,
    verify_authorize,
    verify_estop_attestation,
    verify_pending_auth,
)
from rcan.message_signing import message_signing_input, verify_message_v1  # noqa: E402

HERE = Path(__file__).parent
VECTORS = json.loads((HERE / "vectors" / "hitl" / "hitl-v1.json").read_text(encoding="utf-8"))
SCHEMAS = HERE / "fixtures" / "hitl-schemas"
RURI = "rcan://local.rcan/generic/so-arm101/0000000b"
SESSION = "gate-held-0000000000000001"


class _Signer:
    """An approver's hybrid key pair (what `robot-md approver init` makes)."""

    def __init__(self, principal_id: str = "operator") -> None:
        self.principal_id = principal_id
        self.key = HybridKey.generate()

    @property
    def approver(self) -> Approver:
        return self.key.approver(self.principal_id)

    def authorize(self, envelope: dict, **overrides) -> dict:
        msg = build_authorize(ruri=envelope["ruri"], thought_id=invoke_thought_id(envelope),
                              principal_id=self.principal_id)
        msg.update(overrides)
        return self.key.sign(msg)


SIGNER = _Signer()


def _envelope(**kw) -> dict:
    env = {"msg_id": str(uuid.uuid4()), "type": "rcan/v1/invoke",
           "ruri": "rcan://RRN-000000000011/arm", "scope": "MANIPULATE",
           "tool_name": "arm.home", "tool_args": {"speed": 0.2}}
    env.update(kw)
    return env


def _now() -> int:
    return int(time.time() * 1000)


def _check(env: dict, auth: object, **kw):
    kw.setdefault("approvers", (SIGNER.approver,))
    kw.setdefault("now_ms", _now())
    return verify_authorize(auth, envelope=env, **kw)


# --- the gateway's RC-004 behaviour, unchanged ----------------------------------


def test_a_signed_authorize_from_a_declared_approver_passes():
    env = _envelope()
    r = _check(env, SIGNER.authorize(env))
    assert r.accepted, r.reason
    assert r.principal_id == "operator" and r.thought_id == invoke_thought_id(env)


def test_it_names_one_command_only():
    env = _envelope()
    auth = SIGNER.authorize(env)
    for change in ({"tool_args": {"speed": 1.0}}, {"tool_name": "arm.reach"},
                   {"ruri": "rcan://RRN-000000000012/arm"}, {"msg_id": "other"},
                   {"scope": "NAVIGATE"}):
        r = _check({**env, **change}, auth)
        assert not r.accepted, change
        assert "AUTHORIZE" in r.reason


def test_reject_tampering_and_strangers_are_denied():
    env = _envelope()
    assert "REJECT" in _check(env, SIGNER.authorize(env, decision="REJECT")).reason
    tampered = SIGNER.authorize(env)
    tampered["principal_id"] = "mallory"
    assert not _check(env, tampered).accepted
    stranger = _Signer("operator")
    r = _check(env, stranger.authorize(env))
    assert not r.accepted and "hitl_approvers" in r.reason
    r = _check(env, SIGNER.authorize(env, principal_id="someone"))
    assert not r.accepted and "principal_id" in r.reason


def test_stale_future_and_unsigned_are_denied():
    env = _envelope()
    now = _now()
    assert "older" in _check(env, SIGNER.authorize(env, timestamp_ms=now - 301_000), now_ms=now).reason
    assert "future" in _check(env, SIGNER.authorize(env, timestamp_ms=now + 120_000), now_ms=now).reason
    unsigned = {k: v for k, v in SIGNER.authorize(env).items() if k != "sig"}
    assert not _check(env, unsigned).accepted
    other = _Signer()
    swapped = SIGNER.authorize(env)
    swapped["pq_signing_pub"] = base64.b64encode(other.key.ml_dsa_public).decode()
    assert not _check(env, swapped).accepted


def test_ml_dsa_half_stripped_or_garbled_is_denied():
    env = _envelope()
    auth = SIGNER.authorize(env)
    garbled = {**auth, "sig": {**auth["sig"], "ml_dsa": base64.b64encode(b"\0" * 3309).decode()}}
    assert not _check(env, garbled).accepted
    stripped = {**auth, "sig": {k: v for k, v in auth["sig"].items() if k != "ml_dsa"}}
    assert not _check(env, stripped).accepted


def test_no_approvers_declared_is_a_deny():
    env = _envelope()
    r = _check(env, SIGNER.authorize(env), approvers=())
    assert not r.accepted and "hitl_approvers" in r.reason


@pytest.mark.parametrize("junk", ["x", 7, [], {"message_type": True}, {"message_type": 45},
                                  {"message_type": 45, "decision": "APPROVE", "ruri": None}])
def test_malformed_authorization_is_a_deny_never_an_exception(junk):
    env = _envelope()
    assert verify_authorize(junk, envelope=env, approvers=(SIGNER.approver,), now_ms=0).accepted is False


def test_thought_id_is_stable_and_treats_absent_args_as_empty():
    env = _envelope()
    assert invoke_thought_id(env) == invoke_thought_id(dict(reversed(list(env.items()))))
    no_args = {k: v for k, v in env.items() if k != "tool_args"}
    assert invoke_thought_id(no_args) == invoke_thought_id({**no_args, "tool_args": {}})
    assert invoke_thought_id(no_args) == invoke_thought_id({**no_args, "tool_args": None})
    assert invoke_thought_id(env).startswith("invoke-sha256:")


@pytest.mark.parametrize("raw", [
    "oops", [{"principal_id": "x"}],
    [{"principal_id": "x", "ed25519_pub": "AAAA", "pq_pub_sha256": "0" * 64}],
    [{"principal_id": "x", "ed25519_pub": base64.b64encode(b"k" * 32).decode(),
      "pq_pub_sha256": "zz"}],
    [{"principal_id": "x", "ed25519_pub": base64.b64encode(b"k" * 32).decode(),
      "pq_pub_sha256": "0" * 64, "key_storage": 3}],
])
def test_malformed_approver_lists_raise(raw):
    with pytest.raises(ValueError):
        approvers_from_manifest({"hitl_approvers": raw})


def test_approver_entry_round_trips_with_optional_members():
    entry = approver_entry("operator", SIGNER.key, key_storage=KEY_STORAGE_KEYCHAIN_BIOMETRIC,
                           purpose="hitl_approver")
    (a,) = approvers_from_manifest({"hitl_approvers": [entry]})
    assert a.ed25519_pub == SIGNER.key.ed25519_public
    assert a.pq_pub_sha256 == SIGNER.key.pq_pub_sha256
    assert a.key_storage == KEY_STORAGE_KEYCHAIN_BIOMETRIC and a.purpose == "hitl_approver"
    plain = approver_entry("operator", SIGNER.key)
    assert set(plain) == {"principal_id", "ed25519_pub", "pq_pub_sha256"}
    assert approvers_from_manifest(None) == () and approvers_from_manifest({}) == ()


def test_pq_key_resolved_by_kid_when_not_embedded():
    env = _envelope()
    auth = SIGNER.key.sign(build_authorize(ruri=env["ruri"], thought_id=invoke_thought_id(env),
                                           principal_id="operator"), include_public_key=False)
    assert "pq_signing_pub" not in auth
    assert not _check(env, auth).accepted  # no key, no resolver
    keys = {SIGNER.key.pq_kid: SIGNER.key.ml_dsa_public}
    assert _check(env, auth, pq_key_resolver=keys.get).accepted
    # a resolver that returns some other key cannot vouch for it
    other = _Signer()
    assert not _check(env, auth, pq_key_resolver=lambda _kid: other.key.ml_dsa_public).accepted
    assert not _check(env, auth, pq_key_resolver=lambda _kid: None).accepted


def test_max_age_is_configurable_and_30_s_for_moves():
    assert max_age_for(TOOL_PLAN_EXECUTE) == MOVE_MAX_AGE_S == 30.0
    assert max_age_for(TOOL_TRUST_PROMOTE) == DEFAULT_MAX_AGE_S == 300.0
    env = _envelope()
    now = _now()
    auth = SIGNER.authorize(env, timestamp_ms=now - 31_000)
    assert _check(env, auth, now_ms=now).accepted  # default 300 s
    r = _check(env, auth, now_ms=now, max_age_s=MOVE_MAX_AGE_S)
    assert not r.accepted and "older than 30 s" in r.reason
    assert _check(env, auth, now_ms=now, max_age_s=60).accepted
    for bad in (float("inf"), float("nan"), -1, True, "30"):
        r = _check(env, auth, now_ms=now, max_age_s=bad)  # a bad limit denies, never widens
        assert not r.accepted and "max_age_s is invalid" in r.reason


def test_autonomy_lease_is_an_admin_action_with_a_30_s_limit():
    assert TOOL_AUTONOMY_LEASE == "autonomy.lease"
    assert action_scope(TOOL_AUTONOMY_LEASE) == "admin"
    assert max_age_for(TOOL_AUTONOMY_LEASE) == MOVE_MAX_AGE_S == 30.0
    pending = build_pending_auth(ruri=RURI, tool_name=TOOL_AUTONOMY_LEASE, tool_args={"lease_minutes": 60},
                                 proposer_id="agent:x", model_id="x", confidence=1.0,
                                 session_token=SESSION)
    assert pending["original_command"]["scope"] == "admin"
    env = envelope_from_pending(pending)
    assert env["scope"] == "admin" and pending["thought_id"] == invoke_thought_id(env)


def test_an_approver_with_another_purpose_is_refused():
    entry = approver_entry("operator", SIGNER.key, purpose="robot_identity")
    with pytest.raises(ValueError, match="purpose"):
        approvers_from_manifest({"hitl_approvers": [entry]})
    # an Approver built in code with another purpose is denied at verification too
    env = _envelope()
    auth = SIGNER.authorize(env)
    wrong = (Approver("operator", SIGNER.key.ed25519_public, SIGNER.key.pq_pub_sha256,
                      purpose="robot_identity"),)
    r = verify_authorize(auth, envelope=env, approvers=wrong, now_ms=_now())
    assert not r.accepted and "purpose" in r.reason
    right = (Approver("operator", SIGNER.key.ed25519_public, SIGNER.key.pq_pub_sha256,
                      purpose=APPROVER_PURPOSE),)
    assert verify_authorize(auth, envelope=env, approvers=right, now_ms=_now()).accepted


# --- single use ---------------------------------------------------------------


def test_an_approval_is_good_once():
    env = _envelope()
    spent = SpentApprovals()
    now = _now()
    r = _check(env, SIGNER.authorize(env), now_ms=now)
    assert consume_authorization(spent, r, now_ms=now)
    assert not consume_authorization(spent, r, now_ms=now)
    # a second, fresh AUTHORIZE for the same command is spent too (thought key)
    r2 = _check(env, SIGNER.authorize(env), now_ms=now)
    assert r2.accepted and not consume_authorization(spent, r2, now_ms=now)
    # a denied result never consumes
    assert not consume_authorization(spent, _check(env, "junk"), now_ms=now)


def test_spent_approvals_forget_what_could_no_longer_pass():
    spent = SpentApprovals()
    assert spent.consume(("a",), now_ms=0, until_ms=10)
    assert not spent.consume(("a",), now_ms=5, until_ms=10)
    assert spent.consume(("b",), now_ms=11, until_ms=20)
    assert len(spent) == 1  # "a" pruned


def test_replay_after_a_simulated_restart_is_refused(tmp_path):
    path = tmp_path / "spent.jsonl"
    env = _envelope()
    now = _now()
    r = _check(env, SIGNER.authorize(env), now_ms=now)
    journal = JsonlSpentJournal(path)
    first = SpentApprovals.rebuild(journal.read(), now_ms=now, journal=journal)
    assert consume_authorization(first, r, now_ms=now)
    assert oct(os.stat(path).st_mode & 0o777) == "0o600"
    del first  # the process restarts
    second = SpentApprovals.rebuild(journal.read(), now_ms=now + 1000, journal=journal)
    assert not consume_authorization(second, r, now_ms=now + 1000)
    # once it could no longer pass the age check, the rebuilt set forgets it
    later = SpentApprovals.rebuild(journal.read(), now_ms=(r.valid_until_ms or 0) + 1)
    assert len(later) == 0


def test_a_journal_failure_denies_and_marks_nothing():
    def broken(_record):
        raise OSError("disk full")

    spent = SpentApprovals(journal=broken)
    with pytest.raises(SpentJournalError):
        spent.consume(("k",), now_ms=0, until_ms=10)
    assert len(spent) == 0


def test_journal_records_and_damaged_journals(tmp_path):
    seen: list[dict] = []
    spent = SpentApprovals(journal=seen.append)
    spent.consume(("a", "b"), now_ms=0, until_ms=50)
    assert seen == [{"kind": SPENT_RECORD_KIND, "keys": ["a", "b"], "until_ms": 50}]
    assert {r["keys"][0] for r in spent.records()} == {"a", "b"}
    with pytest.raises(SpentJournalError):
        SpentApprovals.rebuild([{"kind": "other"}], now_ms=0)
    with pytest.raises(SpentJournalError):
        SpentApprovals.rebuild([{"kind": SPENT_RECORD_KIND, "keys": "a", "until_ms": 5}], now_ms=0)
    path = tmp_path / "j.jsonl"
    path.write_text('{"kind":"rcan-hitl-spent-v1","keys":["a"],"until_ms":9}\n{"kind":"rcan-hi')
    assert len(JsonlSpentJournal(path).read()) == 1  # a torn final line was never acknowledged
    path.write_text('garbage\n{"kind":"rcan-hitl-spent-v1","keys":["a"],"until_ms":9}\n')
    with pytest.raises(SpentJournalError):
        JsonlSpentJournal(path).read()
    assert JsonlSpentJournal(tmp_path / "missing.jsonl").read() == []


# --- builders validate against today's rcan-spec schemas --------------------------


def _validator(name: str):
    jsonschema = pytest.importorskip("jsonschema")
    referencing = pytest.importorskip("referencing")
    schemas = {p.name: json.loads(p.read_text()) for p in SCHEMAS.glob("*.json")}
    registry = referencing.Registry().with_resources(
        (s["$id"], referencing.Resource.from_contents(s)) for s in schemas.values()
    )
    return jsonschema.Draft7Validator(schemas[name], registry=registry)


def _cell_and_pending(**kw):
    cell = HybridKey.generate()
    args = plan_tool_args(plan_hash="f" * 64, robot_id="RRN-000000000011", trust_tier="L1_ATOMIC_ASSIST",
                          robot_md_sha256="a" * 64, envelope_sha256="b" * 64, estop_attest_id=None)
    pending = build_pending_auth(ruri=RURI, tool_name=TOOL_PLAN_EXECUTE, tool_args=args,
                                 proposer_id="agent:example/model-1", model_id="example/model-1",
                                 confidence=0.7, session_token=SESSION,
                                 display={"plan": {"goal": "x", "steps": [{"v": 0.15}]}}, **kw)
    return cell, args, pending


def test_builders_are_schema_valid_signed_or_not():
    cell, _args, pending = _cell_and_pending()
    signed_pending = cell.sign(pending)
    _validator("pending_auth.json").validate(pending)
    _validator("pending_auth.json").validate(unsigned_view(signed_pending))
    assert pending["requires_auth_from_role"] == 3
    assert pending["original_command"]["scope"] == "control"
    auth = SIGNER.key.sign(build_authorize(ruri=RURI, thought_id=pending["thought_id"], principal_id="operator"))
    _validator("authorize.json").validate(unsigned_view(auth))
    estop = build_estop_attestation_pending(ruri=RURI, stop_device_id="estop-main",
                                            auth_qr_session_id="authqr-1", session_token=SESSION)
    _validator("pending_auth.json").validate(estop)
    promote = build_pending_auth(
        ruri=RURI, tool_name=TOOL_TRUST_PROMOTE,
        tool_args=promote_tool_args(robot_id="RRN-1", from_tier="L0_OBSERVE", to_tier="L1_ATOMIC_ASSIST",
                                    arm=True, evidence_audit_hashes=["c" * 64], estop_attest_id=None,
                                    auth_qr_session_id=None),
        proposer_id="agent:x", model_id="x", confidence=1.0, session_token=SESSION)
    _validator("pending_auth.json").validate(promote)
    _validator("command.json").validate(build_command(ruri=RURI, principal_id="agent:x", action="arm.home",
                                                      session_token=SESSION))
    # the signing members are the only extras: the full signed message is not schema-valid
    assert list(_validator("authorize.json").iter_errors(auth))


def test_pending_auth_ttl_and_display_rules():
    _cell, _args, pending = _cell_and_pending(timestamp_ms=1000)
    assert pending["expires_at_ms"] == 1000 + 30_000
    with pytest.raises(ValueError):
        build_pending_auth(ruri=RURI, tool_name="x", tool_args={}, proposer_id="a", model_id="m",
                           confidence=1, session_token=SESSION, display={"tool_args": {}})


def test_gate_flow_end_to_end_with_current_state():
    cell, args, pending = _cell_and_pending()
    signed_pending = cell.sign(pending)
    # the phone checks the cell-signed notice before drawing the card
    pr = verify_pending_auth(signed_pending, cell_ml_dsa_public=cell.ml_dsa_public,
                             cell_ed25519_public=cell.ed25519_public, now_ms=_now())
    assert pr.accepted, pr.reason
    assert pr.tool_name == TOOL_PLAN_EXECUTE and pr.tool_args == args
    auth = SIGNER.key.sign(build_authorize(ruri=RURI, thought_id=pr.thought_id, principal_id="operator"))
    now = _now()
    ok = verify_against_pending(auth, pending=pending, approvers=(SIGNER.approver,), now_ms=now,
                                current_tool_args=args, tool_name=TOOL_PLAN_EXECUTE)
    assert ok.accepted, ok.reason
    for change in ({"trust_tier": "L0_OBSERVE"}, {"robot_md_sha256": "d" * 64},
                   {"envelope_sha256": "e" * 64}, {"plan_hash": "0" * 64}):
        r = verify_against_pending(auth, pending=pending, approvers=(SIGNER.approver,), now_ms=now,
                                   current_tool_args={**args, **change})
        assert not r.accepted and "thought_id" in r.reason, change
    r = verify_against_pending(auth, pending=pending, approvers=(SIGNER.approver,), now_ms=now,
                               tool_name=TOOL_TRUST_PROMOTE)
    assert not r.accepted
    r = verify_against_pending(auth, pending=pending, approvers=(SIGNER.approver,),
                               now_ms=pending["expires_at_ms"] + 1)
    assert not r.accepted and "expired" in r.reason
    # a PENDING_AUTH whose thought_id was edited no longer names its command
    forged = {**pending, "thought_id": auth["thought_id"][:-1] + ("1" if auth["thought_id"].endswith("0") else "0")}
    assert not verify_against_pending(auth, pending=forged, approvers=(SIGNER.approver,), now_ms=now).accepted
    assert not verify_pending_auth(cell.sign(forged), cell_ml_dsa_public=cell.ml_dsa_public,
                                   cell_ed25519_public=cell.ed25519_public).accepted
    # the card's display members are signed by the cell: edit one and the notice fails
    edited = json.loads(json.dumps(signed_pending))
    edited["original_command"]["parameters"]["plan"]["goal"] = "y"
    assert not verify_pending_auth(edited, cell_ml_dsa_public=cell.ml_dsa_public,
                                   cell_ed25519_public=cell.ed25519_public).accepted
    other = HybridKey.generate()
    assert not verify_pending_auth(signed_pending, cell_ml_dsa_public=other.ml_dsa_public,
                                   cell_ed25519_public=other.ed25519_public).accepted
    assert not verify_pending_auth("junk", cell_ml_dsa_public=b"", cell_ed25519_public=b"").accepted


def test_estop_attestation():
    pending = build_estop_attestation_pending(ruri=RURI, stop_device_id="estop-main",
                                              auth_qr_session_id="authqr-1", session_token=SESSION)
    assert pending["original_command"]["parameters"]["statement"] == estop_statement("estop-main")
    assert "0 PL/SIL" in estop_statement("estop-main")
    auth = SIGNER.key.sign(build_authorize(ruri=RURI, thought_id=pending["thought_id"], principal_id="operator"))
    now = _now()
    r = verify_estop_attestation(auth, pending=pending, approvers=(SIGNER.approver,), now_ms=now,
                                 stop_device_id="estop-main")
    assert r.accepted, r.reason
    assert r.message_id == auth["message_id"] and r.stop_device_id == "estop-main"
    assert r.expires_at_ms == auth["timestamp_ms"] + 1_800_000
    assert not verify_estop_attestation(auth, pending=pending, approvers=(SIGNER.approver,), now_ms=now,
                                        stop_device_id="estop-other").accepted
    tweaked = json.loads(json.dumps(pending))
    tweaked["original_command"]["parameters"]["statement"] = "I promise it is fine."
    assert "statement" in verify_estop_attestation(auth, pending=tweaked, approvers=(SIGNER.approver,),
                                                   now_ms=now).reason
    # a move's pending item is not an attestation request
    _cell, _a, move = _cell_and_pending()
    assert not verify_estop_attestation(auth, pending=move, approvers=(SIGNER.approver,), now_ms=now).accepted
    with pytest.raises(ValueError):
        estop_statement("x", "9")


def test_plan_bytes_match():
    raw = b'{"goal":"x"}'
    h = hashlib.sha256(raw).hexdigest()
    assert plan_bytes_match(raw, h) and plan_bytes_match(raw, "sha256:" + h.upper())
    assert not plan_bytes_match(raw + b" ", h) and not plan_bytes_match("str", h)  # type: ignore[arg-type]


# --- the committed cross-language vectors -----------------------------------------


def _vector_keys() -> dict[str, HybridKey]:
    out = {}
    for name, k in VECTORS["test_keys"].items():
        if name == "warning":
            continue
        key = HybridKey.from_seeds(hashlib.sha256(k["ml_dsa_65_seed_label"].encode()).digest(),
                                   hashlib.sha256(k["ed25519_seed_label"].encode()).digest())
        assert base64.b64encode(key.ml_dsa_public).decode() == k["ml_dsa_65_public_key_base64"]
        assert base64.b64encode(key.ed25519_public).decode() == k["ed25519_public_key_base64"]
        assert key.pq_kid == k["pq_kid"] and key.pq_pub_sha256 == k["pq_pub_sha256"]
        out[name] = key
    return out


def test_vector_keys_derive_from_their_labels():
    keys = _vector_keys()
    (a,) = approvers_from_manifest(VECTORS["manifest_safety"])
    assert a == keys["approver"].approver(a.principal_id, key_storage=a.key_storage)


@pytest.mark.parametrize("case", VECTORS["thought_id_cases"], ids=lambda c: c["name"])
def test_vector_thought_ids(case):
    bound = {k: case["envelope"].get(k) for k in ("msg_id", "ruri", "scope", "tool_name", "tool_args")}
    if bound["tool_args"] is None:
        bound["tool_args"] = {}
    raw = canonical_json(bound)
    assert raw == base64.b64decode(case["canonical_preimage_base64"])
    assert raw.decode("utf-8") == case["canonical_preimage_utf8"]
    assert hashlib.sha256(raw).hexdigest() == case["sha256"]
    assert invoke_thought_id(case["envelope"]) == case["thought_id"] == "invoke-sha256:" + case["sha256"]


@pytest.mark.parametrize("case", VECTORS["signed_messages"], ids=lambda c: c["name"])
def test_vector_signed_messages(case):
    keys = _vector_keys()
    key = keys[case["signer"]]
    msg = case["message"]
    si = message_signing_input(msg)
    assert si == base64.b64decode(case["signing_input_base64"])
    assert hashlib.sha256(si).hexdigest() == case["signing_input_sha256"]
    assert verify_message_v1(msg, key.ml_dsa_public, expected_ed25519_public=key.ed25519_public)
    # Ed25519 is deterministic: re-signing reproduces that half byte for byte
    resigned = key.sign({k: v for k, v in msg.items() if k not in ("sig", "pq_kid", "pq_signing_pub")})
    assert resigned["sig"]["ed25519"] == case["expected_ed25519_signature_base64"] == msg["sig"]["ed25519"]
    schema = "pending_auth.json" if msg["message_type"] == 10 else "authorize.json"
    _validator(schema).validate(unsigned_view(msg))
    if msg["message_type"] == 10:
        cell = keys["cell"]
        assert verify_pending_auth(msg, cell_ml_dsa_public=cell.ml_dsa_public,
                                   cell_ed25519_public=cell.ed25519_public).accepted
        assert msg["thought_id"] == invoke_thought_id(envelope_from_pending(msg))


def test_vector_plan_bytes():
    pb = VECTORS["plan_bytes"]
    assert plan_bytes_match(base64.b64decode(pb["canonical_plan_bytes_base64"]), pb["plan_hash"])


@pytest.mark.parametrize("case", VECTORS["verdicts"], ids=lambda c: c["name"])
def test_vector_verdicts(case):
    keys = _vector_keys()
    msgs = {c["name"]: c["message"] for c in VECTORS["signed_messages"]}
    approvers = approvers_from_manifest(VECTORS["manifest_safety"])
    assert keys["approver"].approver(approvers[0].principal_id, key_storage=approvers[0].key_storage) == approvers[0]
    pending = {k: v for k, v in msgs[case["pending"]].items() if k not in ("sig", "pq_kid", "pq_signing_pub")}
    spent = SpentApprovals()
    for earlier in case.get("spent_before", []):
        prior = verify_against_pending(msgs[earlier], pending=pending, approvers=approvers, now_ms=case["now_ms"])
        assert consume_authorization(spent, prior, now_ms=case["now_ms"])
    if pending["original_command"]["action"] == TOOL_ESTOP_ATTEST:
        r = verify_estop_attestation(msgs[case["authorization"]], pending=pending, approvers=approvers,
                                     now_ms=case["now_ms"])
        accepted = r.accepted and consume_authorization(spent, r, now_ms=case["now_ms"])
    else:
        r = verify_against_pending(msgs[case["authorization"]], pending=pending, approvers=approvers,
                                   now_ms=case["now_ms"], current_tool_args=case.get("current_tool_args"))
        accepted = r.accepted and consume_authorization(spent, r, now_ms=case["now_ms"])
        if r.accepted and not accepted:
            r = type(r)(False, "AUTHORIZE: this approval was already used")
    assert accepted is case["expect_accepted"], r.reason
    if "expect_reason_contains" in case:
        assert case["expect_reason_contains"] in r.reason


@pytest.mark.parametrize("case", VECTORS["manifest_safety_refused"], ids=lambda c: c["name"])
def test_vector_refused_manifests(case):
    with pytest.raises(ValueError, match=case["expect_error_contains"]):
        approvers_from_manifest(case["manifest_safety"])


def test_vector_lease_thought_id_matches_rcan_spec_fixture():
    (case,) = [c for c in VECTORS["thought_id_cases"] if c["name"] == "autonomy_lease"]
    # rcan-spec fixtures/hitl-approval/hitl-approval-v0.1.json preimage_cases[autonomy_lease]
    assert case["thought_id"] == (
        "invoke-sha256:7200053057c5fa19920e0c35574069fe317f0f45afdfebe43d2c9b573d6b5851"
    )
