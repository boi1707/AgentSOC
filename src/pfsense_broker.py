"""mTLS client for the firewall-local lease protocol."""

import json
import re
import ssl
import time
from dataclasses import dataclass
from pathlib import Path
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
LIVE_MODE = "pfsense"
PROBE_ID = "0" * 32


class BrokerReconciliation(PermanentMutation):
    """The broker cannot establish safe ownership or table identity."""


@dataclass(frozen=True)
class LeaseObservation:
    revision: int
    runtime_member: bool
    owned: bool
    suspended: bool
    lease_status: str | None
    expiry: int | None
    admission: int | None = None


class LeaseBrokerClient:
    def __init__(
        self, origin, identity, *, ca_file, certificate_file, key_file, ruleset=None, transport=None
    ):
        validate_origin(origin)
        if not _IDENTITY.fullmatch(identity):
            raise ValueError("Invalid broker identity")
        tls = ssl.create_default_context(cafile=ca_file)
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        tls.load_cert_chain(certificate_file, key_file)
        self.origin, self.identity = origin.rstrip("/"), identity
        self.ruleset = ruleset
        self._tls, self._transport = tls, transport

    @classmethod
    def from_settings(cls, settings, *, transport=None):
        proof = broker_acceptance(settings, current=False)
        return cls(
            settings.pfsense_broker_url,
            proof["identity"],
            ruleset=proof["ruleset_sha256"],
            ca_file=settings.pfsense_broker_ca_file,
            certificate_file=settings.pfsense_broker_cert_file,
            key_file=settings.pfsense_broker_key_file,
            transport=transport,
        )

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
                    if payload.get("reason") in {
                        "ownership_reconciliation_required",
                        "externally_owned_membership",
                        "ruleset_identity_drift",
                        "runtime_table_missing",
                        "unexpected_table_membership",
                    }:
                        raise BrokerReconciliation
                    raise PermanentMutation
                return self._parse(payload, lease_id, source, operation, fields)
        except (httpx.HTTPError, ValueError, TypeError):
            # A timed-out mutation may have reached the firewall. The worker must observe
            # the same lease ID before deciding whether another request is appropriate.
            raise UnknownMutation from None

    def _parse(self, data, lease_id, source, operation, fields):
        if (
            data.get("firewall_identity") != self.identity
            or (self.ruleset is not None and data.get("ruleset_sha256") != self.ruleset)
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
            status, expiry, admission = None, None, None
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
            status, expiry, admission = record["status"], record["expires"], record["admission"]
        return LeaseObservation(
            data["revision"],
            data["runtime_member"],
            data["owned"],
            data["suspended"],
            status,
            expiry,
            admission,
        )


def validate_origin(origin):
    try:
        target = urlsplit(origin)
        port = target.port
        if (
            target.scheme == "https"
            and port
            and port != 443
            and target.netloc == f"{_LAB_PEER}:{port}"
            and target.path in {"", "/"}
            and not target.query
            and not target.fragment
        ):
            return
    except ValueError:
        pass
    raise ValueError("Broker requires a dedicated private HTTPS listener")


def broker_acceptance(settings, *, current=True):
    """Operator attestation is separate from network reachability and worker readiness."""
    validate_origin(settings.pfsense_broker_url)
    try:
        with Path(settings.pfsense_broker_acceptance_file).open("rb") as source:
            raw = source.read(_LIMIT + 1)
        if len(raw) > _LIMIT:
            raise ValueError
        proof = json.loads(raw)
        if (
            not isinstance(proof, dict)
            or proof.get("exclusive_writer_verified") is not True
            or proof.get("staging_acceptance_verified") is not True
            or proof.get("origin") != settings.pfsense_broker_url
            or not _IDENTITY.fullmatch(proof.get("identity", ""))
            or not re.fullmatch(r"[a-f0-9]{64}", proof.get("ruleset_sha256", ""))
            or type(proof.get("valid_until")) is not int
            or (current and proof["valid_until"] <= time.time())
        ):
            raise ValueError
    except (OSError, ValueError, TypeError):
        raise ValueError("A valid independent pfSense broker acceptance file is required") from None
    return proof


def enforcement_status(store):
    managed = store.managed
    if managed and managed.mode == LIVE_MODE:
        try:
            proof = broker_acceptance(managed.settings, current=False)
        except ValueError:
            return {"live_available": False, "reason": "broker_acceptance_invalid"}
        if proof["valid_until"] <= time.time():
            return {"live_available": False, "reason": "broker_acceptance_expired"}
        if proof["identity"] != managed.identity or proof["ruleset_sha256"] != managed.ruleset:
            return {"live_available": False, "reason": "broker_acceptance_identity_changed"}
        if not managed.accepting:
            return {"live_available": False, "reason": "broker_admission_disabled"}
        with store.connect() as db:
            if managed.broker_ready(db):
                return {"live_available": True, "reason": None}
            diagnostic = db.execute(
                "SELECT reason,observed_at FROM pfsense_broker_diagnostics WHERE identity=?",
                (managed.identity,),
            ).fetchone()
        return {
            "live_available": False,
            "reason": diagnostic[0] if diagnostic and diagnostic[0] else "broker_worker_not_ready",
            "last_probe_at": diagnostic[1] if diagnostic else None,
        }
    return {"live_available": False, "reason": "no_verified_write_transport"}
