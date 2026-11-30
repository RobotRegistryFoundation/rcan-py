# CLAUDE.md — rcan-py

The official Python SDK for the RCAN robot communication protocol (PyPI name: `rcan`). Python 3.10+. Surface: `RobotURI` (parse/build/validate `rcan://` URIs), `RegistryClient` (async CRUD against the rcan.dev API), the `rcan-validate` CLI, plus `RCANMessage`, `NodeClient`, and the message-type constants.

**Don't write version numbers into this file.** `rcan/version.py` is the single source of truth for `SPEC_VERSION` and `SDK_VERSION`; `__init__.py` and `message.py` re-export it. For the spec side see [rcan.dev/compatibility](https://rcan.dev/compatibility). (This file previously carried three mutually contradictory version numbers.)

## SPEC_VERSION bump protocol

When the RCAN spec releases a new stable version, all seven land together:

1. `rcan/__init__.py` — `__spec_version__`, `SPEC_VERSION`
2. `rcan/message.py` — `SPEC_VERSION`
3. `pyproject.toml` — `version` (minor bump)
4. `rcan/__init__.py` — `__version__`
5. `tests/test_version.py` — assertions for the new version strings
6. `CHANGELOG.md` — new entry at top
7. `pytest tests/ -q` to confirm green, then commit

`SPEC_VERSION` must stay in sync with the `rcan-spec` repo's `package.json` version field — drift here silently breaks conformance claims downstream.

## Gotchas

- **`validate_config()` returns a `ValidationResult`, not a tuple** (since 0.3.0). Guard with `hasattr(result, 'ok')` — `valid, errors = result` still works for the legacy tuple path. OpenCastor's `castor/rcan/sdk_compat.py` carries this compatibility shim.
- **`encode_minimal()` takes a `shared_secret` parameter.** Using `msg_id` as the HMAC key is deprecated (2026-03-19) — don't copy that pattern from older code.
- **MessageType integers are canonical and fixed**, verified by `tests/test_canonical_types.py`. Never renumber one; add at the end.
- Transport split: `encode_compact()` / `decode_compact()` for RCAN-over-MQTT, `encode_minimal()` for ESTOP frames.
- `RegistryClient` defaults to `https://rcan.dev` via `DEFAULT_BASE_URL`.

## Conventions

- Type hints on all public functions.
- **Async-first for IO**, with `_run_sync()` wrappers for convenience — new IO surfaces follow the same shape.
- Raise from the `rcan.exceptions` hierarchy, never a raw `Exception`.
- **No dependencies beyond stdlib + optional `httpx`.** Keeping this SDK lightweight is deliberate; adding a dependency is a real decision, not a convenience.
