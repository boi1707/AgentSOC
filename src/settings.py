import ipaddress
import json
import math
import os
import re
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlsplit

from dotenv import load_dotenv

from .response_adapters import (
    PFSENSE_ALIAS,
    PFSENSE_LAB_TARGET,
    PFSENSE_MAX_TTL,
    PFSENSE_WRITE_BLOCKER,
    PfSenseAdapter,
)

DEFAULT_PROTECTED_NETWORKS = ("10.8.0.0/24", "192.168.10.0/24", "127.0.0.0/8", "169.254.0.0/16")


@dataclass
class Settings:
    db: str = "data/agentsoc.db"
    ingest_key: str = ""
    approve_key: str = ""
    llm_mode: str = "mock"
    llm_url: str = ""
    llm_key: str = ""
    llm_model: str = ""
    response_mode: str = "dry-run"
    confidence: float = 0.85
    quiet: float = 30
    gap: float = 600
    poll: float = 2
    hi_level: int = 12
    cap: int = 40
    log_level: str = "INFO"
    log_component: str = ""
    host_ips: dict = field(default_factory=lambda: {"10.8.0.3": "192.168.10.20"})
    hosts: tuple = ("win-victim", "gateway", "kali")
    protected: tuple[str, ...] = DEFAULT_PROTECTED_NETWORKS
    gateway: str = "10.8.0.2"
    ssh_key: str = "data/block_key"
    known_hosts: str = "data/known_hosts"
    tg_token: str = ""
    tg_chat: str = ""
    embedded_worker: bool = False
    demo: bool = False
    admin_username: str = "admin"
    admin_password: str = ""
    secure_cookie: bool = False
    lease_seconds: float = 120
    wazuh_source: str = "wazuh"
    wazuh_retrieval_enabled: bool = False
    wazuh_indexer_url: str = ""
    wazuh_indexer_username: str = ""
    wazuh_indexer_password_file: str = ""
    wazuh_indexer_ca_file: str = ""
    wazuh_indexer_index_pattern: str = "wazuh-alerts-*"
    wazuh_retrieval_timeout: float = 3
    wazuh_retrieval_window: int = 120
    wazuh_retrieval_max_alerts: int = 20
    wazuh_retrieval_max_queries: int = 3
    thehive_url: str = ""
    thehive_key: str = ""
    shuffle_hook: str = ""
    vt_key: str = ""
    vt_sha256_enabled: bool = False
    vt_exclude_ips: tuple = ()
    vt_interval: float = 16
    vt_daily_limit: int = 500
    shuffle_callback_secret: str = ""
    telegram_live_response_enabled: bool = False
    telegram_users: dict = field(default_factory=dict)
    telegram_notify_chats: tuple = ()
    proposal_ttl: int = 86400
    auto_response_mode: str = "disabled"
    auto_response_rule_ids: tuple[str, ...] = ()
    auto_response_ttl: int = 120
    auto_response_confidence: float = 0.95
    pfsense_live_enabled: bool = False
    pfsense_broker_url: str = ""
    pfsense_broker_acceptance_file: str = ""
    pfsense_broker_ca_file: str = ""
    pfsense_broker_cert_file: str = ""
    pfsense_broker_key_file: str = ""
    pfsense_url: str = ""
    pfsense_hostname: str = ""
    pfsense_api_key_file: str = ""
    pfsense_ca_file: str = ""
    pfsense_alias: str = PFSENSE_ALIAS
    pfsense_timeout: float = 5
    pfsense_block_ttl: int = PFSENSE_MAX_TTL
    pfsense_allowed_networks: tuple[str, ...] = (str(PFSENSE_LAB_TARGET),)

    @classmethod
    def from_env(cls):
        load_dotenv()
        protected = os.getenv("PROTECTED_NETWORKS", "").strip()
        additions = tuple(value.strip() for value in protected.split(",")) if protected else ()
        return cls(
            db=os.getenv("DEMO_DB", "data/demo/agentsoc.db")
            if os.getenv("DEMO_MODE", "0") == "1"
            else os.getenv("DB", "data/agentsoc.db"),
            ingest_key=os.getenv("INGEST_KEY", ""),
            approve_key=os.getenv("APPROVE_KEY", ""),
            llm_mode=os.getenv("LLM_MODE", "mock"),
            llm_url=os.getenv("LLM_URL", ""),
            llm_key=os.getenv("LLM_API_KEY", ""),
            llm_model=os.getenv("LLM_MODEL", ""),
            response_mode=os.getenv("RESPONSE_MODE", "dry-run"),
            confidence=float(os.getenv("MIN_CONFIDENCE", "0.85")),
            quiet=float(os.getenv("QUIET_SECONDS", "30")),
            gap=float(os.getenv("GAP_SECONDS", "600")),
            poll=float(os.getenv("POLL_SECONDS", "2")),
            hi_level=int(os.getenv("HI_LEVEL", "12")),
            cap=int(os.getenv("CAP", "40")),
            log_level=os.getenv("LOG_LEVEL", "INFO").upper(),
            log_component=os.getenv("LOG_COMPONENT", ""),
            host_ips=json.loads(os.getenv("HOST_IPS", '{"10.8.0.3":"192.168.10.20"}')),
            hosts=tuple(os.getenv("HOST_NAMES", "win-victim,gateway,kali").split(",")),
            protected=tuple(dict.fromkeys((*DEFAULT_PROTECTED_NETWORKS, *additions))),
            gateway=os.getenv("GATEWAY", "10.8.0.2"),
            ssh_key=os.getenv("SSH_KEY", "data/block_key"),
            known_hosts=os.getenv("KNOWN_HOSTS", "data/known_hosts"),
            tg_token=os.getenv("TG_TOKEN", ""),
            tg_chat=os.getenv("TG_CHAT", ""),
            embedded_worker=os.getenv("EMBEDDED_WORKER", "0") == "1",
            demo=os.getenv("DEMO_MODE", "0") == "1",
            admin_username=os.getenv("ADMIN_USERNAME", "admin"),
            admin_password=os.getenv("ADMIN_PASSWORD", ""),
            secure_cookie=os.getenv("SESSION_COOKIE_SECURE", "0") == "1",
            lease_seconds=float(os.getenv("JOB_LEASE_SECONDS", "120")),
            wazuh_source=os.getenv("WAZUH_SOURCE_ID", "wazuh"),
            wazuh_retrieval_enabled=os.getenv("WAZUH_RETRIEVAL_ENABLED", "0") == "1",
            wazuh_indexer_url=os.getenv("WAZUH_INDEXER_URL", ""),
            wazuh_indexer_username=os.getenv("WAZUH_INDEXER_USERNAME", ""),
            wazuh_indexer_password_file=os.getenv("WAZUH_INDEXER_PASSWORD_FILE", ""),
            wazuh_indexer_ca_file=os.getenv("WAZUH_INDEXER_CA_FILE", ""),
            wazuh_indexer_index_pattern=os.getenv("WAZUH_INDEXER_INDEX_PATTERN", "wazuh-alerts-*"),
            wazuh_retrieval_timeout=float(os.getenv("WAZUH_RETRIEVAL_TIMEOUT_SECONDS", "3")),
            wazuh_retrieval_window=int(os.getenv("WAZUH_RETRIEVAL_WINDOW_SECONDS", "120")),
            wazuh_retrieval_max_alerts=int(os.getenv("WAZUH_RETRIEVAL_MAX_ALERTS", "20")),
            wazuh_retrieval_max_queries=int(os.getenv("WAZUH_RETRIEVAL_MAX_QUERIES", "3")),
            thehive_url=os.getenv("THEHIVE_URL", "").rstrip("/"),
            thehive_key=os.getenv("THEHIVE_KEY", ""),
            shuffle_hook=os.getenv("SHUFFLE_HOOK", ""),
            vt_key=os.getenv("VT_KEY", ""),
            vt_sha256_enabled=os.getenv("VT_SHA256_ENABLED", "0") == "1",
            vt_exclude_ips=tuple(x.strip() for x in os.getenv("VT_EXCLUDE_IPS", "").split(",") if x.strip()),
            vt_interval=float(os.getenv("VT_REQUEST_INTERVAL", "16")),
            vt_daily_limit=int(os.getenv("VT_DAILY_LIMIT", "500")),
            shuffle_callback_secret=os.getenv("SHUFFLE_CALLBACK_SECRET", ""),
            telegram_live_response_enabled=os.getenv("TELEGRAM_LIVE_RESPONSE_ENABLED", "0") == "1",
            telegram_users=json.loads(os.getenv("TELEGRAM_USERS", "{}")),
            telegram_notify_chats=tuple(
                x.strip() for x in os.getenv("TELEGRAM_NOTIFY_CHATS", "").split(",") if x.strip()
            ),
            proposal_ttl=int(os.getenv("PROPOSAL_TTL_SECONDS", "86400")),
            auto_response_mode=os.getenv("AUTO_RESPONSE_MODE", "disabled"),
            auto_response_rule_ids=tuple(
                part.strip() for part in os.environ["AUTO_RESPONSE_RULE_IDS"].split(",")
            )
            if os.getenv("AUTO_RESPONSE_RULE_IDS")
            else (),
            auto_response_ttl=int(os.getenv("AUTO_RESPONSE_TTL_SECONDS", "120")),
            auto_response_confidence=float(os.getenv("AUTO_RESPONSE_MIN_CONFIDENCE", "0.95")),
            pfsense_live_enabled=os.getenv("PFSENSE_LIVE_ENABLED", "0") == "1",
            pfsense_broker_url=os.getenv("PFSENSE_BROKER_URL", ""),
            pfsense_broker_acceptance_file=os.getenv("PFSENSE_BROKER_ACCEPTANCE_FILE", ""),
            pfsense_broker_ca_file=os.getenv("PFSENSE_BROKER_CA_FILE", ""),
            pfsense_broker_cert_file=os.getenv("PFSENSE_BROKER_CERT_FILE", ""),
            pfsense_broker_key_file=os.getenv("PFSENSE_BROKER_KEY_FILE", ""),
            pfsense_url=os.getenv("PFSENSE_URL", ""),
            pfsense_hostname=os.getenv("PFSENSE_HOSTNAME", ""),
            pfsense_api_key_file=os.getenv("PFSENSE_API_KEY_FILE", ""),
            pfsense_ca_file=os.getenv("PFSENSE_CA_FILE", ""),
            pfsense_alias=os.getenv("PFSENSE_ALIAS", PFSENSE_ALIAS),
            pfsense_timeout=float(os.getenv("PFSENSE_TIMEOUT", "5")),
            pfsense_block_ttl=int(os.getenv("PFSENSE_BLOCK_TTL_SECONDS", str(PFSENSE_MAX_TTL))),
            pfsense_allowed_networks=tuple(
                value.strip()
                for value in os.getenv("PFSENSE_ALLOWED_NETWORKS", str(PFSENSE_LAB_TARGET)).split(",")
                if value.strip()
            ),
        )

    @property
    def integration_secrets(self):
        hook = urlsplit(self.shuffle_hook)
        return tuple(
            v
            for v in (
                self.thehive_key,
                self.vt_key,
                self.shuffle_callback_secret,
                self.shuffle_hook,
                hook.path if self.shuffle_hook and len(hook.path) > 1 else "",
                hook.query,
                *[v for _, v in parse_qsl(hook.query) if len(v) >= 16],
                *[v for v in hook.path.split("/") if len(v) >= 16],
                *(
                    (
                        self.wazuh_indexer_url.rstrip("/"),
                        self.wazuh_indexer_username,
                        self.wazuh_indexer_password_file,
                        self.wazuh_indexer_ca_file,
                    )
                    if self.wazuh_retrieval_enabled
                    else ()
                ),
            )
            if v
        )

    def validate(self):
        for network in self.protected:
            try:
                # IPv4Network also accepts bare addresses and dotted masks.
                # The configuration contract requires canonical prefix notation.
                if not isinstance(network, str) or not re.fullmatch(r"[^/]+/(?:0|[1-9][0-9]?)", network):
                    raise ValueError
                ipaddress.IPv4Network(network, strict=True)
            except ValueError:
                raise ValueError(
                    "PROTECTED_NETWORKS requires comma-separated IPv4 CIDRs without host bits"
                ) from None
        try:
            ipaddress.IPv4Address(self.gateway)
        except ValueError:
            raise ValueError("GATEWAY must be an IPv4 address") from None
        if self.shuffle_callback_secret and len(self.shuffle_callback_secret) < 32:
            raise ValueError("SHUFFLE_CALLBACK_SECRET requires at least 32 characters")
        if self.shuffle_callback_secret and self.shuffle_callback_secret in (
            self.ingest_key,
            self.approve_key,
            self.llm_key,
            self.tg_token,
            self.admin_password,
        ):
            raise ValueError("SHUFFLE_CALLBACK_SECRET must be an independent secret")
        if not 60 <= self.proposal_ttl <= 86400:
            raise ValueError("PROPOSAL_TTL_SECONDS must be 60..86400")
        if not isinstance(self.telegram_users, dict) or any(
            not re.fullmatch(r"[0-9]+", str(k)) or not isinstance(v, str) or not v
            for k, v in self.telegram_users.items()
        ):
            raise ValueError("TELEGRAM_USERS must map numeric Telegram user IDs to local usernames")
        if any(not re.fullmatch(r"-?[0-9]+", x) for x in self.telegram_notify_chats):
            raise ValueError("TELEGRAM_NOTIFY_CHATS must contain numeric chat IDs")
        if self.shuffle_hook:
            hook = urlsplit(self.shuffle_hook)
            if (
                hook.scheme not in {"http", "https"}
                or not hook.hostname
                or hook.username
                or hook.password
                or hook.fragment
            ):
                raise ValueError("Invalid SHUFFLE_HOOK")
        if not math.isfinite(self.vt_interval) or self.vt_interval < 16:
            raise ValueError("VT_REQUEST_INTERVAL must be at least 16 seconds")
        if not 1 <= self.vt_daily_limit <= 500:
            raise ValueError("VT_DAILY_LIMIT must be between 1 and 500")
        for ip in self.vt_exclude_ips:
            ipaddress.ip_address(ip)
        if bool(self.thehive_url) != bool(self.thehive_key):
            raise ValueError("THEHIVE_URL and THEHIVE_KEY must both be configured or both empty")
        if self.thehive_url:
            endpoint = urlsplit(self.thehive_url)
            if (
                endpoint.scheme not in {"http", "https"}
                or not endpoint.hostname
                or endpoint.username
                or endpoint.password
                or endpoint.query
                or endpoint.fragment
            ):
                raise ValueError("Invalid THEHIVE_URL")
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", self.wazuh_source):
            raise ValueError("WAZUH_SOURCE_ID must be 1..64 letters, digits, underscore or hyphen")
        if self.wazuh_retrieval_enabled:
            from .wazuh_retrieval import validate_config

            validate_config(self)
        if len(self.ingest_key) < 24 or len(self.approve_key) < 24:
            raise ValueError("Set separate INGEST_KEY and APPROVE_KEY of at least 24 characters")
        if self.ingest_key == self.approve_key:
            raise ValueError("INGEST_KEY and APPROVE_KEY must be different")
        if self.pfsense_live_enabled or self.response_mode == "pfsense":
            from .pfsense_broker import broker_acceptance

            if (
                self.response_mode == "pfsense"
                and self.pfsense_live_enabled
                and self.llm_mode == "live"
                and not self.demo
                and self.pfsense_broker_url
                and self.pfsense_broker_acceptance_file
            ):
                broker_acceptance(self)
            else:
                raise ValueError(
                    f"pfSense mutation is unavailable ({PFSENSE_WRITE_BLOCKER}); keep PFSENSE_LIVE_ENABLED=0"
                )
        PfSenseAdapter.validate_settings(self)
        from .automatic_response import validate_settings as validate_automatic_response

        validate_automatic_response(self)
        if self.llm_mode not in {"mock", "live"} or self.response_mode not in {"dry-run", "ssh", "pfsense"}:
            raise ValueError("Invalid LLM_MODE or RESPONSE_MODE")
        if self.llm_mode == "live":
            url = urlsplit(self.llm_url)
            if not all((url.scheme == "https", url.hostname, self.llm_key.strip(), self.llm_model.strip())):
                raise ValueError("Live mode requires HTTPS LLM_URL, LLM_API_KEY and LLM_MODEL")
            if url.username or url.password or url.query or url.fragment:
                raise ValueError("LLM_URL must not contain credentials, query or fragment")
        if self.response_mode == "ssh":
            if self.llm_mode != "live":
                raise ValueError("Mock verdicts cannot execute SSH blocking")
        timings = (self.quiet, self.gap, self.poll)
        if not 0 <= self.confidence <= 1 or not all(math.isfinite(v) and v > 0 for v in timings):
            raise ValueError("Invalid confidence or timing configuration")
        if not 0 <= self.hi_level <= 15 or not 1 <= self.cap <= 40:
            raise ValueError("HI_LEVEL must be 0..15; CAP must be 1..40")
        if self.log_level not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
            raise ValueError("Invalid LOG_LEVEL")
        if self.log_component not in {"", "api", "worker"}:
            raise ValueError("Invalid LOG_COMPONENT")
        if bool(self.tg_token) != bool(self.tg_chat):
            raise ValueError("TG_TOKEN and TG_CHAT must both be configured or both empty")
        if self.demo and (self.llm_mode != "mock" or self.response_mode != "dry-run" or self.tg_token):
            raise ValueError("Demo requires mock, dry-run and no Telegram credentials")
        if not math.isfinite(self.lease_seconds) or self.lease_seconds < 5:
            raise ValueError("JOB_LEASE_SECONDS must be finite and at least 5")
        if self.admin_password and len(self.admin_password) < 24:
            raise ValueError("ADMIN_PASSWORD must contain at least 24 characters")
        if not isinstance(self.host_ips, dict):
            raise ValueError("HOST_IPS must be a JSON object mapping IP addresses")
        for source, target in self.host_ips.items():
            ipaddress.ip_address(source)
            ipaddress.ip_address(target)
