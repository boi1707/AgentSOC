"""mTLS client for the firewall-local lease protocol."""

import json
import re
import ssl
from dataclasses import dataclass
from urllib.parse import urlsplit

import httpx

from .response_adapters import (
    PFSENSE_ALIAS,
    PFSENSE_LAB_TARGET,
    PermanentMutation,
    RetryableMutation,
    UnknownMutation,
)

_ID = re.compile(r"[a-f0-9]{32}")
_IDENTITY = re.compile(r"[a-zA-Z0-9_-]{8,64}")
_LAB_PEER = "10.8.0.5"
_LIMIT = 4096


@dataclass(frozen=True)
class LeaseObservation:
    revision: int
    runtime_member: bool
    owned: bool
    suspended: bool
    lease_status: str | None
    expiry: int | None


class LeaseBrokerClient:
    def __init__(self, origin, identity, *, ca_file, certificate_file, key_file, transport=None):
        target = urlsplit(origin)
        try:
            port = target.port
        except ValueError:
            raise ValueError("Invalid broker HTTPS origin") from None
        if (
            target.scheme != "https"
            or target.hostname != _LAB_PEER
            or not port
            or target.netloc != f"{_LAB_PEER}:{port}"
            or target.path not in {"", "/"}
            or target.query
            or target.fragment
            or port == 443
        ):
            raise ValueError("Broker requires a dedicated private HTTPS listener")
        if not _IDENTITY.fullmatch(identity):
            raise ValueError("Invalid broker identity")
        tls = ssl.create_default_context(cafile=ca_file)
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        tls.load_cert_chain(certificate_file, key_file)
        self.origin, self.identity = origin.rstrip("/"), identity
        self._tls, self._transport = tls, transport

    def observe(self, lease_id, source):
        return self._call("observe", lease_id, source)

    def create(self, lease_id, source, *, revision, admission, expires):
        return self._call("create", lease_id, source, revision=revision, admission=admission, expires=expires)

    def revoke(self, lease_id, source, *, revision):
        return self._call("revoke", lease_id, source, revision=revision)

    def _call(self, operation, lease_id, source, **fields):
        if not isinstance(lease_id, str) or not _ID.fullmatch(lease_id):
            raise PermanentMutation
        if source != str(PFSENSE_LAB_TARGET.network_address):
            raise PermanentMutation
        if any(type(value) is not int or value < 0 for value in fields.values()):
            raise PermanentMutation
        request = {"operation": operation, "id": lease_id, "source": source, **fields}
        try:
            with (
                httpx.Client(
                    verify=self._tls,
                    transport=self._transport,
                    trust_env=False,
                    follow_redirects=False,
                    timeout=httpx.Timeout(8, connect=3),
                    headers={"Accept": "application/json", "Accept-Encoding": "identity"},
                ) as client,
                client.stream("POST", self.origin + "/v1/lease", json=request) as response,
            ):
                if response.status_code in {400, 401, 403, 404}:
                    raise PermanentMutation
                if response.status_code not in {200, 409}:
                    raise UnknownMutation
                if response.headers.get("content-encoding", "identity") != "identity":
                    raise UnknownMutation
                body = bytearray()
                for chunk in response.iter_bytes():
                    if len(body) + len(chunk) > _LIMIT:
                        raise UnknownMutation
                    body.extend(chunk)
                payload = json.loads(body)
                if not isinstance(payload, dict):
                    raise UnknownMutation
                if response.status_code == 409:
                    if payload.get("reason") == "revision_conflict":
                        raise RetryableMutation
                    raise PermanentMutation
                return self._parse(payload, lease_id, source, operation, fields)
        except (httpx.HTTPError, ValueError, TypeError):
            # A timed-out mutation may have reached the firewall. The worker must observe
            # the same lease ID before deciding whether another request is appropriate.
            raise UnknownMutation from None

    def _parse(self, data, lease_id, source, operation, fields):
        if (
            data.get("firewall_identity") != self.identity
            or data.get("table") != PFSENSE_ALIAS
            or data.get("source") != source
            or data.get("traffic_verified") is not False
            or type(data.get("revision")) is not int
            or data["revision"] < 0
            or any(type(data.get(key)) is not bool for key in ("runtime_member", "owned", "suspended"))
            or data["runtime_member"] != data["owned"]
        ):
            raise UnknownMutation
        record = data.get("lease")
        if record is None:
            if operation != "observe":
                raise UnknownMutation
            status, expiry = None, None
        else:
            if (
                not isinstance(record, dict)
                or record.get("id") != lease_id
                or record.get("status") not in {"eligible", "expired", "revoked"}
                or type(record.get("admission")) is not int
                or type(record.get("expires")) is not int
                or record["admission"] > record["expires"]
            ):
                raise UnknownMutation
            if operation == "create" and any(record[key] != fields[key] for key in ("admission", "expires")):
                raise UnknownMutation
            if operation == "revoke" and record["status"] != "revoked":
                raise UnknownMutation
            status, expiry = record["status"], record["expires"]
        return LeaseObservation(
            data["revision"], data["runtime_member"], data["owned"], data["suspended"], status, expiry
        )
