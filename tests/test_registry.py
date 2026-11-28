"""Tests for rcan.registry — RegistryClient (mocked HTTP)."""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from rcan.exceptions import RCANRegistryError
from rcan.registry import RegistryClient, RegistryEntry, RegistryPage

ROBOT_DATA = {
    "rrn": "RRN-000000000042",
    "uri": "rcan://registry.rcan.dev/acme/arm/v2/unit-001",
    "manufacturer": "acme",
    "model": "arm",
    "version": "v2",
    "verification_tier": "community",
    "metadata": {"weight_kg": 1.2},
    "registered_at": "2026-03-05T00:00:00Z",
}


def make_mock_response(data: dict, status: int = 200):
    resp = MagicMock()
    resp.status_code = status
    resp.json.return_value = data
    resp.raise_for_status = MagicMock()
    if status >= 400:
        from httpx import HTTPStatusError

        resp.raise_for_status.side_effect = HTTPStatusError(
            "error", request=None, response=resp
        )
    return resp


# ---------------------------------------------------------------------------
# RegistryEntry
# ---------------------------------------------------------------------------


def test_registry_entry_basic():
    entry = RegistryEntry.from_dict(ROBOT_DATA)
    assert entry.rrn == "RRN-000000000042"
    assert entry.manufacturer == "acme"
    assert entry.model == "arm"
    assert entry.version == "v2"
    assert entry.verification_tier == "community"


def test_registry_entry_uri():
    entry = RegistryEntry.from_dict(ROBOT_DATA)
    uri = entry.uri
    assert uri is not None
    assert uri.manufacturer == "acme"
    assert uri.model == "arm"


def test_registry_entry_no_uri():
    entry = RegistryEntry.from_dict({"rrn": "RRN-000000000001"})
    assert entry.uri is None


def test_registry_entry_repr():
    entry = RegistryEntry.from_dict(ROBOT_DATA)
    assert "RRN-000000000042" in repr(entry)


# ---------------------------------------------------------------------------
# RegistryPage
# ---------------------------------------------------------------------------


def test_registry_page_basic():
    data = {"robots": [ROBOT_DATA, ROBOT_DATA], "meta": {"total": 2, "page": 1}}
    page = RegistryPage.from_dict(data)
    assert len(page) == 2
    assert page.total == 2
    assert page.page == 1


def test_registry_page_iter():
    data = {"robots": [ROBOT_DATA], "meta": {"total": 1}}
    page = RegistryPage.from_dict(data)
    entries = list(page)
    assert len(entries) == 1
    assert entries[0].rrn == "RRN-000000000042"


# ---------------------------------------------------------------------------
# RegistryClient — auth guard
# ---------------------------------------------------------------------------


def test_update_requires_auth():
    client = RegistryClient()
    with pytest.raises(RCANRegistryError, match="API key required"):
        import asyncio

        asyncio.run(client.update("RRN-000000000001", {"weight_kg": 1.0}))


# ---------------------------------------------------------------------------
# RegistryClient — missing httpx
# ---------------------------------------------------------------------------


def test_get_robot_no_httpx():
    client = RegistryClient()
    with patch.dict("sys.modules", {"httpx": None}):
        import asyncio

        with pytest.raises((ImportError, Exception)):
            asyncio.run(client.get_robot("RRN-000000000001"))


# ---------------------------------------------------------------------------
# RegistryClient — mocked HTTP
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_get_robot_success():
    client = RegistryClient()
    mock_resp = make_mock_response(ROBOT_DATA)

    mock_httpx_client = AsyncMock()
    mock_httpx_client.get = AsyncMock(return_value=mock_resp)
    mock_httpx_client.is_closed = False

    with patch("httpx.AsyncClient", return_value=mock_httpx_client):
        # Prime the internal client
        client._client = mock_httpx_client
        entry = await client.get_robot("RRN-000000000042")

    assert entry.rrn == "RRN-000000000042"
    assert entry.manufacturer == "acme"


@pytest.mark.asyncio
async def test_list_robots_success():
    client = RegistryClient()
    data = {"robots": [ROBOT_DATA], "meta": {"total": 1, "page": 1}}
    mock_resp = make_mock_response(data)

    mock_httpx_client = AsyncMock()
    mock_httpx_client.get = AsyncMock(return_value=mock_resp)
    mock_httpx_client.is_closed = False
    client._client = mock_httpx_client

    page = await client.list_robots(manufacturer="acme")
    assert len(page) == 1


def _keys():
    from cryptography.hazmat.primitives.asymmetric import ed25519

    from rcan.crypto import generate_ml_dsa_keypair

    sk = ed25519.Ed25519PrivateKey.generate()
    return generate_ml_dsa_keypair(), sk.private_bytes_raw(), sk.public_key().public_bytes_raw()


def _rrf_client(resp):
    c = AsyncMock()
    c.request = AsyncMock(return_value=resp)
    c.is_closed = False
    return c


@pytest.mark.asyncio
async def test_register_signs_exactly_the_fields_rrf_verifies():
    """RRF (functions/v2/robots/register.ts) verifies the signature over these fields only."""
    import base64

    from rcan.hybrid import verify_body

    kp, ed_sec, ed_pub = _keys()
    client = RegistryClient(api_key="rcan_dev_key_must_not_reach_rrf")
    client._client = AsyncMock()  # rcan.dev must not be called
    resp = make_mock_response({"rrn": "RRN-000000000016", "registered_at": "2026-11-28T00:00:00Z"}, status=201)
    client._rrf_client = _rrf_client(resp)

    result = await client.register(
        name="unit-002", manufacturer="acme", model="arm", firmware_version="2.0",
        keypair=kp, ed25519_secret=ed_sec, ed25519_public=ed_pub, ruri="rcan://example/acme/arm/unit-002",
    )

    assert result["rrn"] == "RRN-000000000016"
    method, path = client._rrf_client.request.call_args.args[:2]
    body = client._rrf_client.request.call_args.kwargs["json"]
    assert (method, path) == ("POST", "/v2/robots/register")
    assert set(body) == {
        "name", "manufacturer", "model", "firmware_version", "rcan_version", "ruri",
        "pq_signing_pub", "pq_kid", "sig",
    }
    assert set(body["sig"]) == {"ml_dsa", "ed25519", "ed25519_pub"}
    assert verify_body(body, base64.b64decode(body["pq_signing_pub"]))
    client._client.post.assert_not_called()


@pytest.mark.asyncio
async def test_rrf_client_never_carries_the_rcan_dev_api_key():
    import httpx

    client = RegistryClient(api_key="rcan_dev_key")
    made = []

    class _Rec(httpx.AsyncClient):
        def __init__(self, *a, **kw):
            made.append(kw.get("headers", {}))
            super().__init__(*a, **kw)

    transport = httpx.MockTransport(lambda req: httpx.Response(200, json={"rrn": "RRN-000000000011"}))
    with patch("httpx.AsyncClient", lambda *a, **kw: _Rec(*a, transport=transport, **kw)):
        await client._rrf_request("GET", "/v2/robots/RRN-000000000011")
    assert made and all("Authorization" not in h for h in made)
    await client.aclose()


@pytest.mark.asyncio
async def test_register_reports_a_refusal():
    kp, ed_sec, ed_pub = _keys()
    client = RegistryClient()
    resp = make_mock_response({"error": "Signature verification failed"}, status=400)
    client._rrf_client = _rrf_client(resp)
    with pytest.raises(RCANRegistryError, match="Signature verification failed"):
        await client.register(
            name="x", manufacturer="acme", model="arm", firmware_version="1",
            keypair=kp, ed25519_secret=ed_sec, ed25519_public=ed_pub,
        )


@pytest.mark.asyncio
async def test_a_410_says_where_to_go():
    client = RegistryClient(api_key="k")
    resp = make_mock_response(
        {"error": "GONE", "message": "rcan.dev no longer issues RRNs.",
         "register_url": "https://robotregistryfoundation.org/v2/robots/register"},
        status=410,
    )
    resp.url = "https://rcan.dev/api/v1/robots"
    c = AsyncMock()
    c.patch = AsyncMock(return_value=resp)
    c.is_closed = False
    client._client = c
    with pytest.raises(RCANRegistryError, match="robotregistryfoundation.org/v2/robots/register"):
        await client.update("RRN-000000000003", {"description": "x"})


@pytest.mark.asyncio
async def test_get_robot_falls_back_to_rrf():
    client = RegistryClient()
    miss = make_mock_response({}, status=404)
    miss.url = "https://rcan.dev/api/v1/robots/RRN-000000000011"
    c = AsyncMock()
    c.get = AsyncMock(return_value=miss)
    c.is_closed = False
    client._client = c
    rrf = {
        "rrn": "RRN-000000000011", "name": "bob-spec-b-pick-place", "manufacturer": "bob-spec-b-pick-place",
        "model": "so-arm101", "firmware_version": "1.0", "verification_status": "unverified",
        "ruri": "rcan://robotregistryfoundation.org/bob-spec-b-pick-place/so-arm101/bob-spec-b-pick-place",
    }
    client._rrf_client = _rrf_client(make_mock_response(rrf))
    entry = await client.get_robot("RRN-000000000011")
    assert entry.rrn == "RRN-000000000011"
    assert entry.version == "1.0"
    assert entry.verification_tier == "unverified"
    assert client._rrf_client.request.call_args.args[:2] == ("GET", "/v2/robots/RRN-000000000011")


@pytest.mark.asyncio
async def test_get_robot_404():
    client = RegistryClient()
    mock_resp = make_mock_response({}, status=404)
    mock_resp.url = "/api/v1/robots/RRN-000099999999"

    mock_httpx_client = AsyncMock()
    mock_httpx_client.get = AsyncMock(return_value=mock_resp)
    mock_httpx_client.is_closed = False
    client._client = mock_httpx_client

    rrf_miss = make_mock_response({"error": "Robot not found"}, status=404)
    rrf_miss.url = "https://robotregistryfoundation.org/v2/robots/RRN-000099999999"
    client._rrf_client = _rrf_client(rrf_miss)
    with pytest.raises(RCANRegistryError, match="Not found"):
        await client.get_robot("RRN-000099999999")


# ---------------------------------------------------------------------------
# RegistryClient.search() — keyword filters
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_search_by_manufacturer():
    client = RegistryClient()
    results = [ROBOT_DATA]
    mock_resp = make_mock_response({"results": results})

    mock_httpx_client = AsyncMock()
    mock_httpx_client.get = AsyncMock(return_value=mock_resp)
    mock_httpx_client.is_closed = False
    client._client = mock_httpx_client

    data = await client.search(manufacturer="acme")
    assert isinstance(data, list)
    assert len(data) == 1
    assert data[0]["manufacturer"] == "acme"


@pytest.mark.asyncio
async def test_search_by_tier():
    client = RegistryClient()
    mock_resp = make_mock_response({"results": [ROBOT_DATA]})

    mock_httpx_client = AsyncMock()
    mock_httpx_client.get = AsyncMock(return_value=mock_resp)
    mock_httpx_client.is_closed = False
    client._client = mock_httpx_client

    data = await client.search(tier="community")
    assert isinstance(data, list)
    # Verify params passed to GET
    call_kwargs = mock_httpx_client.get.call_args
    params = call_kwargs.kwargs.get("params", {}) or {}
    assert "tier" in params


@pytest.mark.asyncio
async def test_search_no_filters_returns_list():
    client = RegistryClient()
    mock_resp = make_mock_response([ROBOT_DATA])

    mock_httpx_client = AsyncMock()
    mock_httpx_client.get = AsyncMock(return_value=mock_resp)
    mock_httpx_client.is_closed = False
    client._client = mock_httpx_client

    data = await client.search()
    assert isinstance(data, list)


@pytest.mark.asyncio
async def test_search_by_model():
    client = RegistryClient()
    mock_resp = make_mock_response({"results": [ROBOT_DATA]})

    mock_httpx_client = AsyncMock()
    mock_httpx_client.get = AsyncMock(return_value=mock_resp)
    mock_httpx_client.is_closed = False
    client._client = mock_httpx_client

    data = await client.search(model="arm")
    assert len(data) == 1


# ---------------------------------------------------------------------------
# Async context manager tests (#10)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_async_context_manager_opens_closes_session():
    """Async with RegistryClient closes the httpx session on exit."""
    async with RegistryClient() as client:
        # Force client creation
        mock_httpx = AsyncMock()
        mock_httpx.is_closed = False
        mock_httpx.aclose = AsyncMock()
        client._client = mock_httpx
        assert client._client is not None

    # aclose should have been called
    mock_httpx.aclose.assert_called_once()


@pytest.mark.asyncio
async def test_context_manager_closes_on_exception():
    """An exception inside the with block still closes the client."""
    mock_httpx = AsyncMock()
    mock_httpx.is_closed = False
    mock_httpx.aclose = AsyncMock()

    with pytest.raises(ValueError, match="boom"):
        async with RegistryClient() as client:
            client._client = mock_httpx
            raise ValueError("boom")

    mock_httpx.aclose.assert_called_once()


def test_search_sync_wrapper():
    """search_sync() returns a list (mock HTTP, no running loop)."""
    client = RegistryClient()
    mock_resp = make_mock_response({"results": [ROBOT_DATA]})

    mock_httpx_client = MagicMock()
    mock_httpx_client.is_closed = False

    # Patch the async get to return our mock response
    async def mock_get(*args, **kwargs):
        return mock_resp

    mock_httpx_client.get = mock_get
    client._client = mock_httpx_client

    result = client.search_sync(manufacturer="acme")
    assert isinstance(result, list)
    assert len(result) == 1
    assert result[0]["manufacturer"] == "acme"
