"""rcan.hitl: human-in-the-loop approvals (PENDING_AUTH, AUTHORIZE) and their checks.

A robot gate holds an AI-proposed action and asks a person to approve it. RCAN
already has the two messages for this (rcan-spec §16):

* **PENDING_AUTH** (MessageType 10, ``schemas/messages/pending_auth.json``): the
  gate's notice that an action is held. Its ``original_command`` is a COMMAND
  (MessageType 1) whose ``action`` is the tool name and whose ``parameters``
  carry ``tool_args`` (what the approval binds) plus anything the gate wants to
  show the person.
* **AUTHORIZE** (MessageType 45, ``schemas/messages/authorize.json``): the
  person's signed APPROVE or REJECT.

Both are signed under RCAN message-signing v1 (ML-DSA-65 + Ed25519,
``spec/message-signing-v1.md``): the PENDING_AUTH by the cell's key, the
AUTHORIZE by an approver key pinned in the signed ROBOT.md
``safety.hitl_approvers``. The signing members (``pq_kid``, ``sig`` and the
optional ``pq_signing_pub``) are the only members beyond the schema; strip them
with :func:`unsigned_view` before schema validation.

**Binding.** An AUTHORIZE names exactly one action through its ``thought_id``:
:func:`invoke_thought_id`, a SHA-256 over the RFC 8785 canonical JSON of
``msg_id`` (the PENDING_AUTH ``message_id``, which doubles as the gate's
nonce), ``ruri``, ``scope``, ``tool_name`` and ``tool_args``. This is the rule
robot-md-gateway has used since RC-004, lifted here so every gate and every
client shares one copy. Change any bound value, for example the trust tier or
a manifest hash inside ``tool_args``, and the approval no longer matches.

**Single use.** :class:`SpentApprovals` makes an approval good for one
dispatch. It can journal every consumption (write-ahead) and be rebuilt from
that journal at startup, so a restart does not reopen replay.

**Freshness.** An AUTHORIZE for a real move must be at most 30 s old
(:data:`MOVE_MAX_AGE_S`); other actions default to 300 s
(:data:`DEFAULT_MAX_AGE_S`). Both are arguments, not constants baked into
the verifier.

**E-stop attestation.** A separate signed human statement that the person
pressed the hardwired emergency stop, saw it stop the robot, released it and
has it within reach. It is an AUTHORIZE with ``tool_name``
``"safety.estop_attest"`` (a convention proposed to rcan-spec, not yet a
standard thought kind), so it validates against today's schemas. It is a
statement, not machine verification of the stop.

What this module does not do: it gives no PL or SIL credit (0 PL/SIL). No
software check here replaces a hardwired ISO 13850 emergency stop, and a
software hold must never require an AUTHORIZE.

Manifest shape::

    safety:
      hitl_approvers:
        - principal_id: operator-1
          ed25519_pub: <base64, 32 bytes raw>
          pq_pub_sha256: <hex SHA-256 of the raw ML-DSA-65 public key>
          key_storage: keychain-biometric-current-set   # optional
          purpose: hitl_approver                        # optional (proposal)

Cross-language vectors: ``tests/vectors/hitl/hitl-v1.json``.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import math
import os
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Protocol

from rcan.encoding import canonical_json
from rcan.exceptions import RCANError

__all__ = [
    # constants
    "AUTHORIZE_MESSAGE_TYPE",
    "PENDING_AUTH_MESSAGE_TYPE",
    "COMMAND_MESSAGE_TYPE",
    "THOUGHT_ID_PREFIX",
    "DEFAULT_MAX_AGE_S",
    "MOVE_MAX_AGE_S",
    "CLOCK_SKEW_S",
    "DEFAULT_REQUIRES_AUTH_FROM_ROLE",
    "ESTOP_ATTEST_VALID_S",
    "TOOL_PLAN_EXECUTE",
    "TOOL_TRUST_PROMOTE",
    "TOOL_ESTOP_ATTEST",
    "TOOL_APPROVERS_SET",
    "TOOL_AUTONOMY_LEASE",
    "APPROVER_PURPOSE",
    "SIGNING_MEMBERS",
    "SPENT_RECORD_KIND",
    "KEY_STORAGE_KEYCHAIN_BIOMETRIC",
    # binding
    "invoke_thought_id",
    "action_thought_id",
    "action_scope",
    "max_age_for",
    "plan_tool_args",
    "promote_tool_args",
    "estop_attest_tool_args",
    "plan_bytes_match",
    # approvers
    "Approver",
    "approvers_from_manifest",
    "approver_entry",
    "HybridKey",
    # builders
    "new_message_id",
    "build_command",
    "build_pending_auth",
    "build_authorize",
    "build_estop_attestation_pending",
    "estop_statement",
    "ESTOP_STATEMENTS",
    "unsigned_view",
    "envelope_from_pending",
    # verification
    "AuthorizeResult",
    "PendingAuthResult",
    "EstopAttestationResult",
    "verify_authorize",
    "verify_against_pending",
    "verify_pending_auth",
    "verify_estop_attestation",
    # single use
    "SpentStore",
    "SpentApprovals",
    "JsonlSpentJournal",
    "SpentJournalError",
    "spent_keys",
    "consume_authorization",
]

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

#: RCAN MessageType of AUTHORIZE (rcan-spec §3.2, §16.4).
AUTHORIZE_MESSAGE_TYPE = 45

#: RCAN MessageType of PENDING_AUTH (rcan-spec §16).
PENDING_AUTH_MESSAGE_TYPE = 10

#: RCAN MessageType of COMMAND.
COMMAND_MESSAGE_TYPE = 1

#: ``thought_id`` prefix for an approval of one action.
THOUGHT_ID_PREFIX = "invoke-sha256:"

#: The members an approval binds, in the preimage of :func:`invoke_thought_id`.
_BOUND_MEMBERS = ("msg_id", "ruri", "scope", "tool_name", "tool_args")

#: Default maximum age of an AUTHORIZE when it arrives (robot-md-gateway's
#: ``ROBOT_MD_HITL_AUTHORIZE_MAX_AGE_S`` default). Used for promote, arm,
#: approver changes and the E-stop attestation.
DEFAULT_MAX_AGE_S = 300.0

#: Maximum age of an AUTHORIZE for one real move (``plan.execute``).
MOVE_MAX_AGE_S = 30.0

#: Allowed clock skew for an AUTHORIZE timestamped slightly in the future.
CLOCK_SKEW_S = 30.0

#: ``requires_auth_from_role`` the builders default to: ADMIN in RCAN v2.1,
#: which OWNER maps to (§16.4 says OWNER or above).
DEFAULT_REQUIRES_AUTH_FROM_ROLE = 3

#: Longest an E-stop attestation stays valid after it was signed (the L1
#: lease). A gate also voids it earlier on any hold, fault, demotion, disarm
#: or manifest change.
ESTOP_ATTEST_VALID_S = 1800.0

#: Tool names of the actions a person approves.
TOOL_PLAN_EXECUTE = "plan.execute"
TOOL_TRUST_PROMOTE = "trust.promote"
TOOL_ESTOP_ATTEST = "safety.estop_attest"
TOOL_APPROVERS_SET = "approvers.set"
#: Full-auto unlock (rcan-spec HiTL approval assurance P7, proposal): one
#: AUTHORIZE promotes one tier and issues a time-boxed autonomy lease.
TOOL_AUTONOMY_LEASE = "autonomy.lease"

#: The only ``purpose`` an approver entry may declare (P3). An entry with any
#: other purpose is refused, so a robot identity key or a manifest signing key
#: can never be read as an approver.
APPROVER_PURPOSE = "hitl_approver"

#: COMMAND ``scope`` per tool name. Any other tool defaults to ``control``.
_TOOL_SCOPES: dict[str, str] = {
    TOOL_PLAN_EXECUTE: "control",
    TOOL_TRUST_PROMOTE: "admin",
    TOOL_ESTOP_ATTEST: "safety",
    TOOL_APPROVERS_SET: "admin",
    TOOL_AUTONOMY_LEASE: "admin",
}

#: Tools whose AUTHORIZE may be at most :data:`MOVE_MAX_AGE_S` old.
_SHORT_LIVED_TOOLS = frozenset({TOOL_PLAN_EXECUTE, TOOL_AUTONOMY_LEASE})

#: Members added by message-signing v1; not part of any message schema.
SIGNING_MEMBERS = ("pq_kid", "sig", "pq_signing_pub")

#: ``kind`` of a :class:`SpentApprovals` journal record.
SPENT_RECORD_KIND = "rcan-hitl-spent-v1"

#: ``key_storage`` value for a biometric-gated, device-only Keychain item
#: (iOS ``.biometryCurrentSet`` + ``WhenPasscodeSetThisDeviceOnly``). This is
#: a software key whose use the OS gates on Face ID or Touch ID. It is not a
#: Secure Enclave key, and a verifier cannot prove from the signature that a
#: biometric check happened.
KEY_STORAGE_KEYCHAIN_BIOMETRIC = "keychain-biometric-current-set"

#: The statement a person signs for an E-stop attestation, by version.
#: ``{stop_device_id}`` is filled from ROBOT.md
#: ``safety.estop.devices[].id`` (robot-md; RCAN ``hardware_safety.physical_estop``
#: stays a boolean).
ESTOP_STATEMENTS: dict[str, str] = {
    "1": (
        "I pressed the red hardwired E-stop {stop_device_id}, it stopped the "
        "robot, I released it, and it is within my reach. This phone, the "
        "Watch and the glasses can only send a software hold with no safety "
        "rating (0 PL/SIL)."
    ),
}


# ---------------------------------------------------------------------------
# Binding
# ---------------------------------------------------------------------------


def invoke_thought_id(envelope: Mapping[str, Any]) -> str:
    """The ``thought_id`` an AUTHORIZE for this action must carry.

    SHA-256 (hex) over the RFC 8785 canonical JSON of the envelope's
    ``msg_id``, ``ruri``, ``scope``, ``tool_name`` and ``tool_args`` (absent
    members as null; absent or null ``tool_args`` as ``{}``), prefixed
    ``invoke-sha256:``. Identical to robot-md-gateway's RC-004 rule.
    """
    bound = {k: envelope.get(k) for k in _BOUND_MEMBERS}
    if bound["tool_args"] is None:
        bound["tool_args"] = {}
    return THOUGHT_ID_PREFIX + hashlib.sha256(canonical_json(bound)).hexdigest()


def action_scope(tool_name: str) -> str:
    """The COMMAND ``scope`` used for ``tool_name`` (``control`` by default)."""
    return _TOOL_SCOPES.get(tool_name, "control")


def action_thought_id(
    *,
    msg_id: str,
    ruri: str,
    tool_name: str,
    tool_args: Mapping[str, Any] | None,
    scope: str | None = None,
) -> str:
    """:func:`invoke_thought_id` from keyword arguments. ``msg_id`` is the
    PENDING_AUTH ``message_id``; ``scope`` defaults to :func:`action_scope`."""
    return invoke_thought_id(
        {
            "msg_id": msg_id,
            "ruri": ruri,
            "scope": scope if scope is not None else action_scope(tool_name),
            "tool_name": tool_name,
            "tool_args": dict(tool_args) if tool_args is not None else {},
        }
    )


def max_age_for(tool_name: str | None) -> float:
    """How old an AUTHORIZE for ``tool_name`` may be: 30 s for
    ``plan.execute`` and ``autonomy.lease``, :data:`DEFAULT_MAX_AGE_S` for
    anything else."""
    return MOVE_MAX_AGE_S if tool_name in _SHORT_LIVED_TOOLS else DEFAULT_MAX_AGE_S


def plan_tool_args(
    *,
    plan_hash: str,
    robot_id: str,
    trust_tier: str,
    robot_md_sha256: str,
    envelope_sha256: str,
    estop_attest_id: str | None,
) -> dict[str, Any]:
    """``tool_args`` of a ``plan.execute`` approval. Tier and both manifest
    hashes are inside, so a demotion, bounds change or re-sign between approval
    and execution voids the approval."""
    return {
        "plan_hash": plan_hash,
        "robot_id": robot_id,
        "trust_tier": trust_tier,
        "robot_md_sha256": robot_md_sha256,
        "envelope_sha256": envelope_sha256,
        "estop_attest_id": estop_attest_id,
    }


def promote_tool_args(
    *,
    robot_id: str,
    from_tier: str,
    to_tier: str,
    arm: bool,
    evidence_audit_hashes: Iterable[str],
    estop_attest_id: str | None,
    auth_qr_session_id: str | None,
) -> dict[str, Any]:
    """``tool_args`` of a ``trust.promote`` approval (convention proposed to
    rcan-spec). ``arm`` true means the same approval also arms the motors."""
    return {
        "robot_id": robot_id,
        "from_tier": from_tier,
        "to_tier": to_tier,
        "arm": bool(arm),
        "evidence_audit_hashes": list(evidence_audit_hashes),
        "estop_attest_id": estop_attest_id,
        "auth_qr_session_id": auth_qr_session_id,
    }


def estop_attest_tool_args(
    *, stop_device_id: str, statement_version: str = "1", auth_qr_session_id: str | None
) -> dict[str, Any]:
    """``tool_args`` of a ``safety.estop_attest`` statement."""
    if statement_version not in ESTOP_STATEMENTS:
        raise ValueError(f"unknown E-stop statement version {statement_version!r}")
    return {
        "stop_device_id": stop_device_id,
        "statement_version": statement_version,
        "auth_qr_session_id": auth_qr_session_id,
    }


def estop_statement(stop_device_id: str, statement_version: str = "1") -> str:
    """The exact words a person signs for an E-stop attestation."""
    try:
        template = ESTOP_STATEMENTS[statement_version]
    except KeyError:
        raise ValueError(f"unknown E-stop statement version {statement_version!r}") from None
    return template.format(stop_device_id=stop_device_id)


def plan_bytes_match(plan_bytes: bytes, plan_hash: str) -> bool:
    """True when SHA-256 (hex) of the exact bytes a gate hashed equals
    ``plan_hash`` (an optional ``sha256:`` prefix is accepted). A client
    hashes the bytes it received and draws the card from those same bytes;
    it never re-serializes the plan."""
    if not isinstance(plan_bytes, (bytes, bytearray)) or not isinstance(plan_hash, str):
        return False
    want = plan_hash[7:] if plan_hash.startswith("sha256:") else plan_hash
    return hashlib.sha256(bytes(plan_bytes)).hexdigest() == want.lower()


# ---------------------------------------------------------------------------
# Approvers
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Approver:
    """One entry of a manifest's ``safety.hitl_approvers``.

    An approver is pinned by its full Ed25519 public key and the SHA-256 of
    its full ML-DSA-65 public key. ``pq_kid`` alone is 32 bits and is never
    trusted as an identity. ``key_storage`` is optional and informational: it
    tells a verifier the assurance level the owner declared. ``purpose`` is
    optional, but when it is set it must be ``hitl_approver``; a verifier
    refuses a signer with any other purpose.
    """

    principal_id: str
    ed25519_pub: bytes
    pq_pub_sha256: str
    key_storage: str | None = None
    purpose: str | None = None


def approvers_from_manifest(safety: object) -> tuple[Approver, ...]:
    """Parse ``safety.hitl_approvers``. Raises ``ValueError`` on a malformed
    entry, so a typo in the owner's list fails closed instead of dropping an
    approver silently."""
    if safety is None:
        return ()
    if not isinstance(safety, dict):
        raise ValueError("safety must be a mapping")
    raw = safety.get("hitl_approvers")
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise ValueError("safety.hitl_approvers must be a list")
    out: list[Approver] = []
    for i, entry in enumerate(raw):
        if not isinstance(entry, dict):
            raise ValueError(f"safety.hitl_approvers[{i}] must be a mapping")
        pid = entry.get("principal_id")
        ed = entry.get("ed25519_pub")
        pq = entry.get("pq_pub_sha256")
        if not isinstance(pid, str) or not pid.strip():
            raise ValueError(f"safety.hitl_approvers[{i}].principal_id is missing")
        try:
            ed_bytes = base64.b64decode(ed, validate=True) if isinstance(ed, str) else b""
        except (binascii.Error, ValueError):
            ed_bytes = b""
        if len(ed_bytes) != 32:
            raise ValueError(
                f"safety.hitl_approvers[{i}].ed25519_pub is not a 32-byte base64 key"
            )
        if not (
            isinstance(pq, str)
            and len(pq) == 64
            and all(c in "0123456789abcdef" for c in pq.lower())
        ):
            raise ValueError(
                f"safety.hitl_approvers[{i}].pq_pub_sha256 is not a SHA-256 hex digest"
            )
        optional: dict[str, str | None] = {}
        for name in ("key_storage", "purpose"):
            value = entry.get(name)
            if value is not None and not isinstance(value, str):
                raise ValueError(f"safety.hitl_approvers[{i}].{name} must be a string")
            optional[name] = value
        if optional["purpose"] is not None and optional["purpose"] != APPROVER_PURPOSE:
            raise ValueError(
                f"safety.hitl_approvers[{i}].purpose is {optional['purpose']!r}; "
                f"an approver's purpose must be {APPROVER_PURPOSE!r}"
            )
        out.append(
            Approver(
                principal_id=pid,
                ed25519_pub=ed_bytes,
                pq_pub_sha256=pq.lower(),
                key_storage=optional["key_storage"],
                purpose=optional["purpose"],
            )
        )
    return tuple(out)


@dataclass(frozen=True)
class HybridKey:
    """An ML-DSA-65 + Ed25519 signing key: an approver's, or a cell's.

    Holds private key material. Never log it, never put it in a model's
    context. Needs ``rcan[pq]`` (pyca ``cryptography>=50``).
    """

    ml_dsa: Any  # rcan.crypto.MlDsaKeyPair
    ed25519_secret: bytes
    ed25519_public: bytes

    def __repr__(self) -> str:
        return f"HybridKey(pq_kid={self.pq_kid!r}, private)"

    @classmethod
    def generate(cls) -> "HybridKey":
        from rcan.crypto import generate_ml_dsa_keypair

        return cls._with_ed25519(generate_ml_dsa_keypair(), os.urandom(32))

    @classmethod
    def from_seeds(cls, ml_dsa_seed: bytes, ed25519_seed: bytes) -> "HybridKey":
        """Rebuild a key from its 32-byte ML-DSA-65 (FIPS 204) and Ed25519 seeds."""
        from rcan.crypto import MlDsaKeyPair

        return cls._with_ed25519(MlDsaKeyPair.from_seed(ml_dsa_seed), ed25519_seed)

    @classmethod
    def _with_ed25519(cls, ml_dsa: Any, ed25519_seed: bytes) -> "HybridKey":
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        priv = Ed25519PrivateKey.from_private_bytes(bytes(ed25519_seed))
        pub = priv.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        return cls(ml_dsa=ml_dsa, ed25519_secret=bytes(ed25519_seed), ed25519_public=pub)

    @property
    def ml_dsa_public(self) -> bytes:
        return bytes(self.ml_dsa.public_key_bytes)

    @property
    def pq_kid(self) -> str:
        return hashlib.sha256(self.ml_dsa_public).hexdigest()[:8]

    @property
    def pq_pub_sha256(self) -> str:
        return hashlib.sha256(self.ml_dsa_public).hexdigest()

    def approver(self, principal_id: str, **optional: str | None) -> Approver:
        """The :class:`Approver` this key is pinned as."""
        return Approver(principal_id, self.ed25519_public, self.pq_pub_sha256, **optional)

    def sign(self, message: Mapping[str, Any], *, include_public_key: bool = True) -> dict[str, Any]:
        """Sign ``message`` under RCAN message-signing v1. ``pq_signing_pub``
        is embedded by default because verifiers pin the full key's hash."""
        from rcan.message_signing import sign_message_v1

        return sign_message_v1(
            dict(message),
            self.ml_dsa,
            ed25519_secret=self.ed25519_secret,
            ed25519_public=self.ed25519_public,
            include_public_key=include_public_key,
        )


def approver_entry(
    principal_id: str,
    key: HybridKey | Approver,
    *,
    key_storage: str | None = None,
    purpose: str | None = None,
) -> dict[str, str]:
    """The ``safety.hitl_approvers`` entry that pins ``key`` (the same shape
    ``robot-md approver init`` prints), with the optional members only when
    given."""
    if isinstance(key, HybridKey):
        ed, pq = key.ed25519_public, key.pq_pub_sha256
    else:
        ed, pq = key.ed25519_pub, key.pq_pub_sha256
    entry = {
        "principal_id": principal_id,
        "ed25519_pub": base64.b64encode(ed).decode("ascii"),
        "pq_pub_sha256": pq,
    }
    if key_storage is not None:
        entry["key_storage"] = key_storage
    if purpose is not None:
        entry["purpose"] = purpose
    return entry


# ---------------------------------------------------------------------------
# Builders
# ---------------------------------------------------------------------------


def new_message_id() -> str:
    """A UUIDv4 string, as every RCAN message_id must be."""
    return str(uuid.uuid4())


def _now_ms() -> int:
    return int(time.time() * 1000)


def build_command(
    *,
    ruri: str,
    principal_id: str,
    action: str,
    session_token: str,
    parameters: Mapping[str, Any] | None = None,
    scope: str | None = None,
    role_level: int = 2,
    priority: str = "NORMAL",
    timestamp_ms: int | None = None,
    message_id: str | None = None,
) -> dict[str, Any]:
    """A COMMAND (type 1), schema-valid as built.

    ``principal_id`` is whoever proposed it (for an AI proposal, the agent).
    ``session_token`` is required by the schema (16 to 512 chars). A gate
    holding a command should put an opaque, non-secret value there, never a
    bearer token.
    """
    msg: dict[str, Any] = {
        "message_type": COMMAND_MESSAGE_TYPE,
        "ruri": ruri,
        "principal_id": principal_id,
        "role_level": role_level,
        "scope": scope if scope is not None else action_scope(action),
        "action": action,
        "timestamp_ms": timestamp_ms if timestamp_ms is not None else _now_ms(),
        "message_id": message_id or new_message_id(),
        "priority": priority,
        "session_token": session_token,
    }
    if parameters is not None:
        msg["parameters"] = dict(parameters)
    return msg


def build_pending_auth(
    *,
    ruri: str,
    tool_name: str,
    tool_args: Mapping[str, Any],
    proposer_id: str,
    model_id: str,
    confidence: float,
    session_token: str,
    display: Mapping[str, Any] | None = None,
    requires_auth_from_role: int = DEFAULT_REQUIRES_AUTH_FROM_ROLE,
    ttl_s: float | None = None,
    timestamp_ms: int | None = None,
    message_id: str | None = None,
    command_message_id: str | None = None,
    proposer_role_level: int = 2,
) -> dict[str, Any]:
    """A PENDING_AUTH (type 10), schema-valid as built (sign it with the
    cell key: ``cell_key.sign(pending)``).

    Its ``message_id`` is the gate's nonce and the ``msg_id`` of the
    ``thought_id`` preimage. ``original_command`` is a COMMAND whose
    ``action`` is ``tool_name`` and whose ``parameters`` are
    ``{"tool_args": tool_args, **display}``; ``display`` carries what the
    person is shown (plan, card fields) and is not part of the binding, so a
    client must draw only what it can check. ``ttl_s`` defaults to
    :func:`max_age_for` the tool.
    """
    if display is not None and "tool_args" in display:
        raise ValueError("display must not carry its own tool_args")
    ts = timestamp_ms if timestamp_ms is not None else _now_ms()
    mid = message_id or new_message_id()
    scope = action_scope(tool_name)
    params: dict[str, Any] = {"tool_args": dict(tool_args)}
    if display:
        params.update(display)
    command = build_command(
        ruri=ruri,
        principal_id=proposer_id,
        action=tool_name,
        session_token=session_token,
        parameters=params,
        scope=scope,
        role_level=proposer_role_level,
        timestamp_ms=ts,
        message_id=command_message_id or new_message_id(),
    )
    ttl = max_age_for(tool_name) if ttl_s is None else float(ttl_s)
    return {
        "message_type": PENDING_AUTH_MESSAGE_TYPE,
        "ruri": ruri,
        "thought_id": action_thought_id(
            msg_id=mid, ruri=ruri, tool_name=tool_name, tool_args=tool_args, scope=scope
        ),
        "original_command": command,
        "confidence": confidence,
        "model_id": model_id,
        "requires_auth_from_role": requires_auth_from_role,
        "expires_at_ms": int(ts + ttl * 1000),
        "timestamp_ms": ts,
        "message_id": mid,
    }


def build_estop_attestation_pending(
    *,
    ruri: str,
    stop_device_id: str,
    auth_qr_session_id: str | None,
    session_token: str,
    statement_version: str = "1",
    proposer_id: str = "gate:robot-gate",
    model_id: str = "none",
    ttl_s: float = DEFAULT_MAX_AGE_S,
    timestamp_ms: int | None = None,
    message_id: str | None = None,
    command_message_id: str | None = None,
) -> dict[str, Any]:
    """The PENDING_AUTH a gate issues to ask for an E-stop attestation.

    No model proposed it: ``confidence`` is 1 and ``model_id`` ``"none"``.
    The statement's exact words travel in ``parameters.statement``; they
    follow from ``statement_version`` and ``stop_device_id``, which the
    approval binds, and :func:`verify_estop_attestation` checks they match.
    """
    tool_args = estop_attest_tool_args(
        stop_device_id=stop_device_id,
        statement_version=statement_version,
        auth_qr_session_id=auth_qr_session_id,
    )
    return build_pending_auth(
        ruri=ruri,
        tool_name=TOOL_ESTOP_ATTEST,
        tool_args=tool_args,
        proposer_id=proposer_id,
        model_id=model_id,
        confidence=1.0,
        session_token=session_token,
        display={"statement": estop_statement(stop_device_id, statement_version)},
        ttl_s=ttl_s,
        timestamp_ms=timestamp_ms,
        message_id=message_id,
        command_message_id=command_message_id,
    )


def build_authorize(
    *,
    ruri: str,
    thought_id: str,
    principal_id: str,
    approve: bool = True,
    timestamp_ms: int | None = None,
    message_id: str | None = None,
) -> dict[str, Any]:
    """An AUTHORIZE (type 45), schema-valid as built, with no extra members
    (the schema has ``additionalProperties: false``). Sign it with the
    approver key: ``approver_key.sign(authorize)``."""
    return {
        "message_type": AUTHORIZE_MESSAGE_TYPE,
        "ruri": ruri,
        "thought_id": thought_id,
        "principal_id": principal_id,
        "decision": "APPROVE" if approve else "REJECT",
        "timestamp_ms": timestamp_ms if timestamp_ms is not None else _now_ms(),
        "message_id": message_id or new_message_id(),
    }


def unsigned_view(message: Mapping[str, Any]) -> dict[str, Any]:
    """``message`` without its message-signing v1 members: the object to
    validate against the RCAN message schemas."""
    return {k: v for k, v in message.items() if k not in SIGNING_MEMBERS}


def envelope_from_pending(
    pending: Mapping[str, Any], *, tool_args: Mapping[str, Any] | None = None
) -> dict[str, Any]:
    """The ``thought_id`` preimage members of a PENDING_AUTH.

    ``tool_args`` replaces the stored ones: a gate passes the values it
    computes from its own current state (tier, manifest hashes), so an
    approval for an older state no longer matches."""
    command = pending["original_command"]
    params = command.get("parameters") or {}
    args = tool_args if tool_args is not None else params.get("tool_args")
    return {
        "msg_id": pending["message_id"],
        "ruri": pending["ruri"],
        "scope": command.get("scope"),
        "tool_name": command.get("action"),
        "tool_args": dict(args) if args is not None else {},
    }


# ---------------------------------------------------------------------------
# Verification
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AuthorizeResult:
    accepted: bool
    reason: str
    principal_id: str | None = None
    message_id: str | None = None
    thought_id: str | None = None
    #: When this approval stops passing the age check (ms since the epoch).
    valid_until_ms: int | None = None
    #: The AUTHORIZE's own ``timestamp_ms``.
    timestamp_ms: int | None = None


def _deny(reason: str) -> AuthorizeResult:
    return AuthorizeResult(accepted=False, reason=reason)


PqKeyResolver = Callable[[str], "bytes | None"]


def verify_authorize(
    message: object,
    *,
    envelope: Mapping[str, Any],
    approvers: tuple[Approver, ...],
    now_ms: int,
    max_age_s: float = DEFAULT_MAX_AGE_S,
    pq_key_resolver: PqKeyResolver | None = None,
) -> AuthorizeResult:
    """Check an AUTHORIZE against the action it must name. Never raises.

    Accepts only when all of these hold:

    * ``message_type`` is 45 and ``decision`` is ``APPROVE`` (``REJECT`` is a deny);
    * ``ruri`` is the envelope's ``ruri``;
    * ``thought_id`` is :func:`invoke_thought_id` of ``envelope``;
    * ``timestamp_ms`` is at most ``max_age_s`` old and not in the future
      beyond :data:`CLOCK_SKEW_S`;
    * the signer is one of ``approvers`` (full Ed25519 key and the SHA-256 of
      the full ML-DSA-65 key; keys carried in the message are only used after
      they hash to a pinned approver);
    * ``principal_id`` is that approver's ``principal_id``;
    * both signature halves verify (message-signing v1).

    The ML-DSA-65 key comes from ``pq_signing_pub`` in the message or, when
    absent, from ``pq_key_resolver(pq_kid)``. Either way its hash must match
    the pinned entry. Single use is the caller's job: see
    :func:`consume_authorization`.
    """
    try:
        return _verify(
            message,
            envelope=envelope,
            approvers=approvers,
            now_ms=now_ms,
            max_age_s=max_age_s,
            pq_key_resolver=pq_key_resolver,
        )
    except Exception as exc:  # malformed input is a deny, never a 500
        return _deny(f"AUTHORIZE could not be checked ({type(exc).__name__})")


def _verify(
    message: object,
    *,
    envelope: Mapping[str, Any],
    approvers: tuple[Approver, ...],
    now_ms: int,
    max_age_s: float,
    pq_key_resolver: PqKeyResolver | None,
) -> AuthorizeResult:
    from rcan.message_signing import verify_message_v1

    if not isinstance(message, dict):
        return _deny("authorization must be an RCAN AUTHORIZE object")
    mt = message.get("message_type")
    if isinstance(mt, bool) or mt != AUTHORIZE_MESSAGE_TYPE:
        return _deny(f"authorization is not an AUTHORIZE (message_type {mt!r}, want 45)")
    decision = message.get("decision")
    if decision == "REJECT":
        return _deny("the operator's AUTHORIZE says REJECT")
    if decision != "APPROVE":
        return _deny(f"AUTHORIZE decision {decision!r} is not APPROVE")
    if message.get("ruri") != envelope.get("ruri"):
        return _deny("AUTHORIZE ruri does not match the INVOKE")
    want = invoke_thought_id(envelope)
    if message.get("thought_id") != want:
        return _deny(
            "AUTHORIZE thought_id does not name this INVOKE "
            "(msg_id, ruri, scope, tool_name and tool_args must match)"
        )
    ts = message.get("timestamp_ms")
    if isinstance(ts, bool) or not isinstance(ts, int):
        return _deny("AUTHORIZE timestamp_ms is not an integer")
    if (
        isinstance(max_age_s, bool)
        or not isinstance(max_age_s, (int, float))
        or not math.isfinite(max_age_s)
        or max_age_s < 0
    ):
        # A bad limit is a misconfiguration: deny, never fall back to a longer window.
        return _deny("max_age_s is invalid")
    if ts > now_ms + CLOCK_SKEW_S * 1000:
        return _deny("AUTHORIZE timestamp_ms is in the future")
    if now_ms - ts > max_age_s * 1000:
        return _deny(f"AUTHORIZE is older than {max_age_s:g} s")
    message_id = message.get("message_id")
    if not isinstance(message_id, str) or not message_id:
        return _deny("AUTHORIZE message_id is missing")
    if not approvers:
        return _deny("the manifest declares no safety.hitl_approvers")
    sig = message.get("sig")
    if not isinstance(sig, dict):
        return _deny(
            "AUTHORIZE is not signed under RCAN message-signing v1 with pq_signing_pub"
        )
    pq_b64 = message.get("pq_signing_pub")
    if isinstance(pq_b64, str):
        pq_pub = base64.b64decode(pq_b64, validate=True)
    elif pq_b64 is None and pq_key_resolver is not None and isinstance(message.get("pq_kid"), str):
        resolved = pq_key_resolver(message["pq_kid"])
        if not isinstance(resolved, (bytes, bytearray)):
            return _deny("AUTHORIZE pq_kid does not resolve to an ML-DSA-65 key")
        pq_pub = bytes(resolved)
    else:
        return _deny(
            "AUTHORIZE is not signed under RCAN message-signing v1 with pq_signing_pub"
        )
    ed_b64 = sig.get("ed25519_pub")
    ed_pub = base64.b64decode(ed_b64, validate=True) if isinstance(ed_b64, str) else b""
    pq_hash = hashlib.sha256(pq_pub).hexdigest()
    approver = next(
        (a for a in approvers if a.ed25519_pub == ed_pub and a.pq_pub_sha256 == pq_hash),
        None,
    )
    if approver is None:
        return _deny("AUTHORIZE signer is not one of the manifest's safety.hitl_approvers")
    if approver.purpose is not None and approver.purpose != APPROVER_PURPOSE:
        return _deny(f"AUTHORIZE signer's purpose is {approver.purpose!r}, not {APPROVER_PURPOSE!r}")
    if message.get("principal_id") != approver.principal_id:
        return _deny("AUTHORIZE principal_id is not the approver's declared principal_id")
    if not verify_message_v1(message, pq_pub, expected_ed25519_public=approver.ed25519_pub):
        return _deny("AUTHORIZE signature did not verify")
    return AuthorizeResult(
        accepted=True,
        reason="ok",
        principal_id=approver.principal_id,
        message_id=message_id,
        thought_id=want,
        valid_until_ms=int(ts + max_age_s * 1000 + CLOCK_SKEW_S * 1000),
        timestamp_ms=ts,
    )


def _pending_problem(pending: object, now_ms: int | None) -> str | None:
    """Why ``pending`` is not a usable PENDING_AUTH, or None."""
    if not isinstance(pending, dict):
        return "pending item is not a PENDING_AUTH object"
    mt = pending.get("message_type")
    if isinstance(mt, bool) or mt != PENDING_AUTH_MESSAGE_TYPE:
        return f"pending item is not a PENDING_AUTH (message_type {mt!r}, want 10)"
    command = pending.get("original_command")
    if not isinstance(command, dict):
        return "PENDING_AUTH original_command is not a COMMAND"
    ct = command.get("message_type")
    if isinstance(ct, bool) or ct != COMMAND_MESSAGE_TYPE:
        return "PENDING_AUTH original_command is not a COMMAND (message_type 1)"
    if command.get("ruri") != pending.get("ruri"):
        return "PENDING_AUTH original_command ruri does not match"
    if not isinstance(pending.get("message_id"), str) or not pending.get("message_id"):
        return "PENDING_AUTH message_id is missing"
    params = command.get("parameters")
    if params is not None and not isinstance(params, dict):
        return "PENDING_AUTH original_command parameters is not an object"
    if pending.get("thought_id") != invoke_thought_id(envelope_from_pending(pending)):
        return "PENDING_AUTH thought_id does not name its own original_command"
    if now_ms is not None:
        exp = pending.get("expires_at_ms")
        if isinstance(exp, bool) or not isinstance(exp, int):
            return "PENDING_AUTH expires_at_ms is not an integer"
        if now_ms > exp:
            return "the pending item has expired"
    return None


def verify_against_pending(
    authorization: object,
    *,
    pending: Mapping[str, Any],
    approvers: tuple[Approver, ...],
    now_ms: int,
    current_tool_args: Mapping[str, Any] | None = None,
    tool_name: str | None = None,
    max_age_s: float | None = None,
    pq_key_resolver: PqKeyResolver | None = None,
) -> AuthorizeResult:
    """Check an AUTHORIZE against the gate's own stored PENDING_AUTH. Never raises.

    * ``pending`` must be the gate's stored copy (never the client's) and not
      yet expired;
    * ``current_tool_args``: what the gate computes now from its own state;
      when given, the thought_id is recomputed from these instead of the
      stored ones, so a demotion or manifest change voids the approval;
    * ``tool_name``: when given, the pending item must be for that tool (an
      attestation cannot be spent as a move);
    * ``max_age_s`` defaults to :func:`max_age_for` the pending tool.
    """
    try:
        problem = _pending_problem(pending, now_ms)
        if problem is not None:
            return _deny(problem)
        action = pending["original_command"].get("action")
        if tool_name is not None and action != tool_name:
            return _deny(f"the pending item is for {action!r}, not {tool_name!r}")
        envelope = envelope_from_pending(pending, tool_args=current_tool_args)
        return verify_authorize(
            authorization,
            envelope=envelope,
            approvers=approvers,
            now_ms=now_ms,
            max_age_s=max_age_for(action) if max_age_s is None else max_age_s,
            pq_key_resolver=pq_key_resolver,
        )
    except Exception as exc:
        return _deny(f"AUTHORIZE could not be checked ({type(exc).__name__})")


@dataclass(frozen=True)
class PendingAuthResult:
    accepted: bool
    reason: str
    thought_id: str | None = None
    tool_name: str | None = None
    tool_args: dict[str, Any] | None = None


def verify_pending_auth(
    pending: object,
    *,
    cell_ml_dsa_public: bytes,
    cell_ed25519_public: bytes,
    now_ms: int | None = None,
) -> PendingAuthResult:
    """A client's check of a PENDING_AUTH before it draws an approval card.
    Never raises.

    The signature must verify against the cell key pinned at pairing (both
    halves), ``thought_id`` must recompute from the message's own
    ``original_command``, and, when ``now_ms`` is given, it must not have
    expired. On success the result carries the ``thought_id`` to sign and the
    bound ``tool_args``.
    """
    from rcan.message_signing import verify_message_v1

    try:
        problem = _pending_problem(pending, now_ms)
        if problem is not None:
            return PendingAuthResult(False, problem)
        assert isinstance(pending, dict)
        if not verify_message_v1(
            pending, cell_ml_dsa_public, expected_ed25519_public=cell_ed25519_public
        ):
            return PendingAuthResult(False, "PENDING_AUTH signature did not verify against the cell key")
        env = envelope_from_pending(pending)
        return PendingAuthResult(
            True, "ok", thought_id=pending["thought_id"],
            tool_name=env["tool_name"], tool_args=env["tool_args"],
        )
    except Exception as exc:
        return PendingAuthResult(False, f"PENDING_AUTH could not be checked ({type(exc).__name__})")


@dataclass(frozen=True)
class EstopAttestationResult:
    accepted: bool
    reason: str
    principal_id: str | None = None
    #: The attestation's id: the AUTHORIZE ``message_id``. Moves and
    #: promotions name it as ``estop_attest_id``.
    message_id: str | None = None
    thought_id: str | None = None
    stop_device_id: str | None = None
    statement_version: str | None = None
    #: Latest moment the attestation is valid. A gate voids it earlier on any
    #: hold, fault, demotion, disarm or manifest change.
    expires_at_ms: int | None = None
    #: When the AUTHORIZE itself stops passing the age check (for the spent set).
    valid_until_ms: int | None = None


def verify_estop_attestation(
    authorization: object,
    *,
    pending: Mapping[str, Any],
    approvers: tuple[Approver, ...],
    now_ms: int,
    stop_device_id: str | None = None,
    max_age_s: float = DEFAULT_MAX_AGE_S,
    valid_for_s: float = ESTOP_ATTEST_VALID_S,
    pq_key_resolver: PqKeyResolver | None = None,
) -> EstopAttestationResult:
    """Check a signed E-stop attestation against the gate's stored request.
    Never raises.

    ``stop_device_id``, when given, is the id from the signed ROBOT.md
    ``safety.estop.devices``; the attestation must name it. The
    statement shown (``parameters.statement``) must be the exact text of the
    bound ``statement_version``. The result is a signed human statement, not
    machine verification of the stop.
    """
    try:
        problem = _pending_problem(pending, now_ms)
        if problem is not None:
            return EstopAttestationResult(False, problem)
        command = pending["original_command"]
        if command.get("action") != TOOL_ESTOP_ATTEST:
            return EstopAttestationResult(
                False, f"the pending item is for {command.get('action')!r}, not {TOOL_ESTOP_ATTEST!r}"
            )
        params = command.get("parameters") or {}
        args = params.get("tool_args") or {}
        device = args.get("stop_device_id")
        version = args.get("statement_version")
        if not isinstance(device, str) or not device:
            return EstopAttestationResult(False, "the attestation names no stop_device_id")
        if stop_device_id is not None and device != stop_device_id:
            return EstopAttestationResult(
                False, "the attestation names a different E-stop than the manifest"
            )
        if not isinstance(version, str) or version not in ESTOP_STATEMENTS:
            return EstopAttestationResult(False, f"unknown E-stop statement version {version!r}")
        shown = params.get("statement")
        if shown is not None and shown != estop_statement(device, version):
            return EstopAttestationResult(
                False, "the statement shown is not the text of its statement_version"
            )
        result = verify_against_pending(
            authorization,
            pending=pending,
            approvers=approvers,
            now_ms=now_ms,
            tool_name=TOOL_ESTOP_ATTEST,
            max_age_s=max_age_s,
            pq_key_resolver=pq_key_resolver,
        )
        if not result.accepted:
            return EstopAttestationResult(False, result.reason)
        assert result.timestamp_ms is not None
        expires = int(result.timestamp_ms + valid_for_s * 1000)
        if now_ms > expires:
            return EstopAttestationResult(False, "the E-stop attestation has expired")
        return EstopAttestationResult(
            True,
            "ok",
            principal_id=result.principal_id,
            message_id=result.message_id,
            thought_id=result.thought_id,
            stop_device_id=device,
            statement_version=version,
            expires_at_ms=expires,
            valid_until_ms=result.valid_until_ms,
        )
    except Exception as exc:
        return EstopAttestationResult(False, f"attestation could not be checked ({type(exc).__name__})")


# ---------------------------------------------------------------------------
# Single use
# ---------------------------------------------------------------------------


class SpentJournalError(RCANError):
    """The spent-approval journal could not be written or read. Treat as a
    deny: an approval that was not recorded could be replayed after a
    restart."""


class SpentStore(Protocol):
    """What a verifier needs to make approvals single use."""

    def consume(self, keys: tuple[str, ...], *, now_ms: int, until_ms: int) -> bool: ...


def spent_keys(result: AuthorizeResult | EstopAttestationResult) -> tuple[str, ...]:
    """The keys an accepted approval is spent under: its ``message_id`` and
    its ``thought_id`` (so a second, fresh AUTHORIZE for the same pending item
    is refused too)."""
    return (f"authorize:{result.message_id}", f"thought:{result.thought_id}")


def consume_authorization(
    spent: SpentStore,
    result: AuthorizeResult | EstopAttestationResult,
    *,
    now_ms: int,
) -> bool:
    """Spend an accepted approval. False if it (or another approval of the
    same pending item) was already used, or if ``result`` was not accepted.
    A journal failure raises :class:`SpentJournalError`; deny on it."""
    if not result.accepted:
        return False
    return spent.consume(
        spent_keys(result), now_ms=now_ms, until_ms=result.valid_until_ms or now_ms
    )


def _spent_record(keys: tuple[str, ...], until_ms: int) -> dict[str, Any]:
    return {"kind": SPENT_RECORD_KIND, "keys": list(keys), "until_ms": int(until_ms)}


class SpentApprovals:
    """AUTHORIZE messages already used, so each approves one dispatch.

    An entry is held until the approval could no longer pass the age check
    anyway (its timestamp plus the max age plus clock skew), so the set stays
    as small as the approvals of the last few minutes. Thread-safe: two
    concurrent requests with one approval cannot both consume it.

    **Persistence.** ``journal`` is called with a record (a small JSON-ready
    dict, see :data:`SPENT_RECORD_KIND`) *before* an approval is marked
    spent and accepted. If it raises, nothing is marked and
    :class:`SpentJournalError` is raised: deny the action. A gate can append
    the record to its audit chain or use :class:`JsonlSpentJournal`, and at
    startup call :meth:`rebuild` with the records it stored, so a restart
    does not reopen replay.
    """

    def __init__(self, journal: Callable[[dict[str, Any]], None] | None = None) -> None:
        self._lock = threading.Lock()
        self._until: dict[str, int] = {}
        self._journal = journal

    def consume(self, keys: tuple[str, ...], *, now_ms: int, until_ms: int) -> bool:
        """Mark ``keys`` spent until ``until_ms``. False if any already is."""
        keys = tuple(keys)
        with self._lock:
            for k in [k for k, t in self._until.items() if t < now_ms]:
                del self._until[k]
            if any(k in self._until for k in keys):
                return False
            if self._journal is not None:
                try:
                    self._journal(_spent_record(keys, until_ms))
                except Exception as exc:
                    raise SpentJournalError(
                        f"could not record a spent approval ({type(exc).__name__}); deny"
                    ) from exc
            for k in keys:
                self._until[k] = until_ms
            return True

    def is_spent(self, key: str, *, now_ms: int) -> bool:
        with self._lock:
            t = self._until.get(key)
            return t is not None and t >= now_ms

    def records(self) -> list[dict[str, Any]]:
        """The live entries as journal records (one per key)."""
        with self._lock:
            return [_spent_record((k,), t) for k, t in sorted(self._until.items())]

    def restore(self, records: Iterable[Mapping[str, Any]], *, now_ms: int) -> int:
        """Load journal records, skipping those that have lapsed. Raises
        :class:`SpentJournalError` on a malformed record, so a damaged
        journal stops startup instead of silently reopening replay. Returns
        the number of keys loaded."""
        loaded = 0
        with self._lock:
            for i, rec in enumerate(records):
                if not isinstance(rec, Mapping) or rec.get("kind") != SPENT_RECORD_KIND:
                    raise SpentJournalError(f"spent journal record {i} is not {SPENT_RECORD_KIND}")
                keys = rec.get("keys")
                until = rec.get("until_ms")
                if (
                    not isinstance(keys, list)
                    or not all(isinstance(k, str) and k for k in keys)
                    or isinstance(until, bool)
                    or not isinstance(until, int)
                ):
                    raise SpentJournalError(f"spent journal record {i} is malformed")
                if until < now_ms:
                    continue
                for k in keys:
                    if self._until.get(k, -1) < until:
                        self._until[k] = until
                    loaded += 1
        return loaded

    @classmethod
    def rebuild(
        cls,
        records: Iterable[Mapping[str, Any]],
        *,
        now_ms: int,
        journal: Callable[[dict[str, Any]], None] | None = None,
    ) -> "SpentApprovals":
        """A set rebuilt from stored records, journaling new ones to ``journal``."""
        spent = cls(journal=journal)
        spent.restore(records, now_ms=now_ms)
        return spent

    def __len__(self) -> int:
        return len(self._until)


class JsonlSpentJournal:
    """A spent-approval journal in a JSON Lines file (mode 0600).

    Each record is appended, flushed and fsynced before the approval is
    accepted. Use it as ``journal`` and rebuild from :meth:`read`::

        journal = JsonlSpentJournal(path)
        spent = SpentApprovals.rebuild(journal.read(), now_ms=now, journal=journal)
    """

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = Path(path)

    def __call__(self, record: dict[str, Any]) -> None:
        line = json.dumps(record, separators=(",", ":"), sort_keys=True) + "\n"
        fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, line.encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)

    def read(self) -> list[dict[str, Any]]:
        """All records. A missing file is an empty journal; a line that is
        not JSON raises :class:`SpentJournalError` (a torn final line from a
        crash mid-write is the one exception: it was never acknowledged)."""
        try:
            text = self.path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return []
        except OSError as exc:
            raise SpentJournalError(f"could not read the spent journal ({exc})") from exc
        lines = text.split("\n")
        out: list[dict[str, Any]] = []
        for i, line in enumerate(lines):
            if not line.strip():
                continue
            try:
                out.append(json.loads(line))
            except ValueError as exc:
                torn_tail = i == len(lines) - 1 and not text.endswith("\n")
                if torn_tail:
                    break
                raise SpentJournalError(f"spent journal line {i + 1} is not JSON") from exc
        return out
