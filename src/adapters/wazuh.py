import ipaddress
import re
from datetime import UTC, datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator

PFSENSE_GROUPS = {"87701": "firewall_block", "87702": "multiple_blocks"}
SNORT3_GROUPS = {"agentsoc", "snort3", "ids"}
SNORT3_RULE_IDS = {"100101", "100102", "100116"}

# Explicit Windows/Sysmon schema. Raw rendering/message fields are deliberately absent.
EVENT_FIELDS = {
    **dict.fromkeys(("processGuid", "parentProcessGuid", "sourceProcessGuid", "targetProcessGuid"), 128),
    **dict.fromkeys(("processId", "parentProcessId", "sourceProcessId", "targetProcessId"), 32),
    **dict.fromkeys(
        (
            "image",
            "parentImage",
            "sourceImage",
            "targetImage",
            "targetFilename",
            "originalFileName",
            "targetObject",
        ),
        2048,
    ),
    **dict.fromkeys(("user", "parentUser"), 512),
    **dict.fromkeys(("commandLine", "parentCommandLine"), 8192),
    **dict.fromkeys(("utcTime", "creationUtcTime"), 64),
    **dict.fromkeys(("sourceIp", "destinationIp"), 64),
    **dict.fromkeys(("sourcePort", "destinationPort", "queryStatus"), 32),
    **dict.fromkeys(("integrityLevel", "protocol", "initiated", "eventType", "type", "grantedAccess"), 128),
    "hashes": 4096,
    "queryName": 1024,
    "queryResults": 4096,
    "details": 4096,
}
SYSTEM_FIELDS = {"eventID": 16, "eventRecordID": 64, "providerName": 256, "channel": 256, "systemTime": 64}
NUMERIC_FIELDS = {
    "processId",
    "parentProcessId",
    "sourceProcessId",
    "targetProcessId",
    "sourcePort",
    "destinationPort",
    "eventID",
    "eventRecordID",
    "queryStatus",
}


def validate_windows_fields(value, fields):
    for key, limit in fields.items():
        item = value.get(key)
        if item is None:
            continue
        valid = isinstance(item, str) or (key in NUMERIC_FIELDS and type(item) is int and item >= 0)
        valid |= key == "initiated" and type(item) is bool
        if not valid or len(str(item)) > limit:
            raise ValueError("Invalid or oversized Windows evidence field: " + key)


class WazuhAlert(BaseModel):
    model_config = ConfigDict(extra="allow")
    id: str = Field(min_length=1, max_length=200)
    rule: dict
    agent: dict = Field(default_factory=dict)
    data: dict = Field(default_factory=dict)
    timestamp: str | None = None

    @field_validator("rule")
    @classmethod
    def valid_rule(cls, value):
        level = value.get("level", 0)
        if isinstance(level, bool) or str(level) not in {str(n) for n in range(16)}:
            raise ValueError("Wazuh level must be an integer from 0 to 15")
        if "groups" in value and (
            not isinstance(value["groups"], list) or any(not isinstance(g, str) for g in value["groups"])
        ):
            raise ValueError("Wazuh rule.groups must be an array of strings")
        return value

    @field_validator("agent")
    @classmethod
    def valid_agent(cls, value):
        if any(
            value.get(key) is not None and not isinstance(value[key], str) for key in ("name", "ip", "id")
        ):
            raise ValueError("Wazuh agent identifiers must be strings")
        return value

    @field_validator("data")
    @classmethod
    def valid_data(cls, value):
        if any(
            value.get(key) is not None and not isinstance(value[key], str)
            for key in ("src_addr", "dst_addr", "srcip", "dstip")
        ):
            raise ValueError("Decoded network addresses must be strings")
        if "win" in value:
            if not isinstance(value["win"], dict):
                raise ValueError("Windows evidence must be an object")
            win = value["win"]
            if any(key in win and not isinstance(win[key], dict) for key in ("eventdata", "system")):
                raise ValueError("Windows eventdata/system must be objects")
            if win.get("system", {}).get("computer") is not None and not isinstance(
                win["system"]["computer"], str
            ):
                raise ValueError("Windows computer identity must be a string")
            event = win.get("eventdata", {})
            validate_windows_fields(event, EVENT_FIELDS)
            validate_windows_fields(win.get("system", {}), SYSTEM_FIELDS)
        return value


def _network_address(value, *, allow_multicast=False):
    if not isinstance(value, str) or "%" in value:
        return None
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    if not (address.is_unspecified or address.is_loopback or (address.is_multicast and not allow_multicast)):
        return address
    return None


def _network_endpoints(data, fields, aliases, *, allow_multicast_destination=False):
    endpoints = []
    for field, alias, allow_multicast in zip(
        fields, aliases, (False, allow_multicast_destination), strict=True
    ):
        address = _network_address(data.get(field), allow_multicast=allow_multicast)
        if address is None or (
            alias in data and _network_address(data[alias], allow_multicast=allow_multicast) != address
        ):
            return None
        endpoints.append(address)
    src, dst = endpoints
    return (src, dst) if src.version == dst.version else None


def _snort3_evidence(data, decoder, rule_id, groups):
    if (
        decoder != "json"
        or not SNORT3_GROUPS <= groups
        or "win" in data
        or not re.fullmatch(r"[0-9]{6}", rule_id)
        or not 100000 <= int(rule_id) <= 120000
    ):
        return False
    sid = data.get("sid")
    if isinstance(sid, str) and re.fullmatch(r"[0-9]{1,10}", sid):
        sid = int(sid)
    if type(sid) is not int or not 1 <= sid <= 0xFFFFFFFF:
        return False
    if "rule" in data:
        signature = data["rule"]
        match = (
            re.fullmatch(r"[0-9]{1,10}:([0-9]{1,10}):[0-9]{1,10}", signature)
            if isinstance(signature, str)
            else None
        )
        if not match or int(match[1]) != sid:
            return False
    return (
        _network_endpoints(
            data, ("src_addr", "dst_addr"), ("srcip", "dstip"), allow_multicast_destination=True
        )
        is not None
    )


def _pfsense_evidence(data, decoder, rule_id, groups):
    if (
        decoder != "pf"
        or rule_id not in PFSENSE_GROUPS
        or "pfsense" not in groups
        or groups.intersection(PFSENSE_GROUPS.values()) != {PFSENSE_GROUPS[rule_id]}
        or groups & {"snort", "snort3"}
        or "win" in data
    ):
        return {}
    endpoints = _network_endpoints(data, ("srcip", "dstip"), ("src_addr", "dst_addr"))
    if endpoints is None:
        return {}
    src, dst = endpoints
    action = data.get("action")
    if isinstance(action, str):
        action = action.lower()
    if action not in (None, "", "block"):
        return {}
    row = {"decoder": "pf", "src_ip": str(src), "dst_ip": str(dst)}
    if rule_id == "87702":
        row["observation_type"] = "correlation"
    if action:
        row["action"] = action
    protocol = data.get("protocol")
    if isinstance(protocol, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9-]{0,15}", protocol):
        row["proto"] = protocol.upper()
    for raw, field in (("srcport", "src_port"), ("dstport", "dst_port")):
        port = data.get(raw)
        if isinstance(port, str) and re.fullmatch(r"[0-9]{1,5}", port):
            port = int(port)
        if type(port) is int and 1 <= port <= 65535:
            row[field] = port
    tracker = data.get("id")
    if type(tracker) in (str, int) and re.fullmatch(r"[0-9]{1,10}", str(tracker)):
        row["firewall_rule_id"] = str(tracker)
    return row


def normalize(alert, host_ips=None):
    host_ips = {"10.8.0.3": "192.168.10.20"} if host_ips is None else host_ips
    alert = WazuhAlert.model_validate(alert).model_dump()
    data, rule, agent = alert["data"], alert["rule"], alert["agent"]
    win = data.get("win") if isinstance(data.get("win"), dict) else {}
    event = win.get("eventdata") if isinstance(win.get("eventdata"), dict) else {}
    decoder = alert.get("decoder")
    decoder = decoder.get("name") if isinstance(decoder, dict) else None
    rule_id, groups = str(rule.get("id", "")), set(rule.get("groups", []))
    pfsense = decoder == "pf" or "pfsense" in groups or rule_id in PFSENSE_GROUPS
    pf_evidence = _pfsense_evidence(data, decoder, rule_id, groups) if pfsense else {}
    # Reserve the observed JSON rules for the Snort 3 validator even if their
    # groups are incomplete. Explicit legacy Snort metadata still has its own path.
    legacy_snort = "snort" in groups and decoder in (None, "snort")
    snort3 = "snort3" in groups or (rule_id in SNORT3_RULE_IDS and not legacy_snort)
    snort_evidence = "src_addr" in data and (decoder == "snort" or rule_id == "100010")
    structured_network = (
        not win
        and not pfsense
        and (
            _snort3_evidence(data, decoder, rule_id, groups)
            if snort3
            else snort_evidence or bool(groups & {"snort", "network", "firewall"})
        )
    )
    network = bool(pf_evidence) or structured_network
    kind = "net" if network else "host" if win else "generic"
    if structured_network:
        src, dst = data.get("src_addr", data.get("srcip")), data.get("dst_addr", data.get("dstip"))
    elif (pfsense or snort3) and not win:
        src, dst = pf_evidence.get("src_ip"), pf_evidence.get("dst_ip")
    else:
        src, dst = event.get("sourceIp", data.get("srcip")), event.get("destinationIp", data.get("dstip"))
    manager = alert.get("manager")
    manager_identity = agent.get("id") == "000" or (
        not agent.get("id")
        and isinstance(manager, dict)
        and bool(agent.get("name"))
        and agent["name"] == manager.get("name")
    )
    sensor = network or ((pfsense or snort3) and not win) or manager_identity
    host = None if sensor else host_ips.get(agent.get("ip"), agent.get("ip"))
    ips = []
    for value in (src, dst, host):
        try:
            value = str(ipaddress.ip_address(value))
            if value not in ips:
                ips.append(value)
        except (ValueError, TypeError):
            pass
    hostname = agent.get("name") or win.get("system", {}).get("computer", "")
    entities = [
        "ip:" + ip
        for ip in ips
        if not (
            ipaddress.ip_address(ip).is_unspecified
            or ipaddress.ip_address(ip).is_multicast
            or ipaddress.ip_address(ip).is_loopback
        )
    ]
    # Network sensors' management identities must never join unrelated flows.
    if not sensor and hostname and str(hostname).strip().lower() not in {"unknown", "n/a", "-", "none"}:
        entities.append("host:" + str(hostname).lower())
    level = int(rule.get("level", 0))
    timestamp, quality = None, "not_provided"
    if alert.get("timestamp"):
        try:
            parsed = datetime.fromisoformat(alert["timestamp"].replace("Z", "+00:00"))
            timestamp = parsed.astimezone(UTC).isoformat() if parsed.tzinfo else None
            quality = "valid" if timestamp else "missing_timezone"
        except ValueError:
            quality = "invalid"
    severity = next(
        label
        for floor, label in ((15, "critical"), (12, "high"), (8, "medium"), (4, "low"), (0, "info"))
        if level >= floor
    )
    event_type = (
        "network"
        if network
        else "sysmon"
        if win
        else "file_integrity"
        if "syscheck" in alert
        else "authentication"
        if any("auth" in str(g) or "sshd" in str(g) for g in rule.get("groups", []))
        else "generic"
    )
    row = {
        "id": alert["id"],
        "level": level,
        "rule": rule_id,
        "kind": kind,
        "description": str(rule.get("description", "")),
        "timestamp": alert.get("timestamp"),
        "hostname": hostname,
        "src_ip": src,
        "dst_ip": dst,
        "host_ip": host,
        "severity": severity,
        "event_type": event_type,
    }
    row.update({k: event[k] for k in EVENT_FIELDS if event.get(k) is not None})
    system = win.get("system", {})
    row.update({k: system[k] for k in SYSTEM_FIELDS if system.get(k) is not None})
    if structured_network:
        row.update(msg=data.get("msg", ""), dst_port=data.get("dst_port"), proto=data.get("proto"))
    row.update(pf_evidence)
    if kind == "generic":
        row["user"] = data.get("dstuser", data.get("srcuser"))
        if isinstance(alert.get("syscheck"), dict):
            row["file"] = alert["syscheck"].get("path")
    return {
        "schema_version": 2,
        "source": "wazuh",
        "external_id": alert["id"],
        "source_timestamp": timestamp,
        "source_time_quality": quality,
        "severity": severity,
        "event_type": event_type,
        "entities": entities,
        "ips": ips,
        "evidence": row,
        "correlation_status": "pending" if entities else "uncorrelated",
    }
