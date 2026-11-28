import json
import ssl

import httpx
import pytest

from src.pfsense_broker import LeaseBrokerClient
from src.response_adapters import PermanentMutation, RetryableMutation, UnknownMutation

ORIGIN = "https://10.8.0.5:8443"
IDENTITY = "lab-firewall"
LEASE = "a" * 32
SOURCE = "10.100.27.10"


@pytest.fixture
def client(monkeypatch):
    real = ssl.create_default_context()
    calls = []
    monkeypatch.setattr(ssl, "create_default_context", lambda *, cafile: calls.append(("ca", cafile)) or real)
    monkeypatch.setattr(
        ssl.SSLContext, "load_cert_chain", lambda self, cert, key: calls.append(("certificate", cert, key))
    )

    def make(handler, origin=ORIGIN):
        return LeaseBrokerClient(
            origin,
            IDENTITY,
            ca_file="ca",
            certificate_file="client-cert",
            key_file="client-key",
            transport=httpx.MockTransport(handler),
        )

    yield make
    assert all(call in [("ca", "ca"), ("certificate", "client-cert", "client-key")] for call in calls)


def success(**updates):
    return {
        "firewall_identity": IDENTITY,
        "table": "AGENTSOC_BLOCKLIST",
        "source": SOURCE,
        "revision": 4,
        "runtime_member": True,
        "owned": True,
        "suspended": False,
        "traffic_verified": False,
        "lease": {"id": LEASE, "admission": 1050, "expires": 1240, "status": "eligible"},
        **updates,
    }


def test_tls_context_and_exact_scoped_create_payload(client):
    def server(request):
        assert request.method == "POST" and str(request.url) == ORIGIN + "/v1/lease"
        assert json.loads(request.content) == {
            "operation": "create",
            "id": LEASE,
            "source": SOURCE,
            "revision": 0,
            "admission": 1050,
            "expires": 1240,
        }
        assert "authorization" not in request.headers
        return httpx.Response(200, json=success())

    broker = client(server)
    assert broker._tls.check_hostname and broker._tls.verify_mode == ssl.CERT_REQUIRED
    result = broker.create(LEASE, SOURCE, revision=0, admission=1050, expires=1240)
    assert result.runtime_member and result.owned and result.expiry == 1240


@pytest.mark.parametrize(
    "status,reason,error",
    [
        (409, "revision_conflict", RetryableMutation),
        (409, "ownership_reconciliation_required", PermanentMutation),
        (403, "forbidden", PermanentMutation),
        (503, "operation_indeterminate", UnknownMutation),
        (302, "redirect", UnknownMutation),
    ],
)
def test_transport_reports_failure_without_retry(client, status, reason, error):
    requests = []

    def serve(request):
        requests.append(request)
        return httpx.Response(status, json={"reason": reason}, headers={"Location": "https://other.invalid"})

    with pytest.raises(error):
        client(serve).observe(LEASE, SOURCE)
    assert len(requests) == 1


@pytest.mark.parametrize(
    "update",
    [
        {"table": "WRONG"},
        {"firewall_identity": "Other"},
        {"revision": True},
        {"traffic_verified": True},
        {"owned": False},
        {"lease": {"id": "b" * 32}},
    ],
)
def test_reject_inconsistent_runtime_identity(client, update):
    with pytest.raises(UnknownMutation):
        client(lambda _: httpx.Response(200, json=success(**update))).observe(LEASE, SOURCE)


@pytest.mark.parametrize(
    "origin",
    [
        "https://10.8.0.5:443",
        "http://10.8.0.5:8443",
        "https://other.invalid:8443",
        "https://user@10.8.0.5:8443",
        "https://10.8.0.5:8443/path",
    ],
)
def test_cannot_reuse_management_service_or_redirect_origin(client, origin):
    with pytest.raises(ValueError):
        client(lambda _: pytest.fail("Unexpected HTTP"), origin)


def test_scope_and_indeterminate_timeout(client):
    def server(request):
        raise httpx.ReadTimeout("not for output", request=request)

    broker = client(server)
    with pytest.raises(PermanentMutation):
        broker.revoke(LEASE, "10.100.27.11", revision=2)
    with pytest.raises(UnknownMutation, match="^$"):
        broker.revoke(LEASE, SOURCE, revision=2)
