#!/usr/bin/env bash
# Exercise only a disposable Compose project. Never start the Telegram poller with fixtures.
set -euo pipefail
image="${1:?Pass the candidate image already built for this commit}"
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
fixture="$(mktemp -d)"
project="agentsoc-rc-ci-$(basename "$fixture" | tr '[:upper:].' '[:lower:]-')"

compose() {
  docker compose --project-name "$project" --env-file "$fixture/rc.env" \
    -f "$root/integrations/rc_staging/compose.yml" "$@"
}
cleanup() {
  compose --profile telegram down --volumes --remove-orphans
  rm -f -- "$fixture/rc.env" "$fixture/backend.env" "$fixture/bridge.json" "$fixture/notify.json"
  rmdir -- "$fixture"
}
trap cleanup EXIT

cat > "$fixture/rc.env" <<EOF
RC_BACKEND_ENV_FILE=$fixture/backend.env
RC_BRIDGE_CONFIG_FILE=$fixture/bridge.json
RC_NOTIFY_CONFIG_FILE=$fixture/notify.json
RC_WEB_PORT=0
EOF
cat > "$fixture/backend.env" <<'ENV'
INGEST_KEY=offline-staging-ingest-fixture-only
APPROVE_KEY=offline-staging-approve-fixture-only
ADMIN_PASSWORD=offline-staging-admin-password-fixture
SHUFFLE_CALLBACK_SECRET=offline-staging-callback-key-for-ci-only
TELEGRAM_USERS={"111":"admin","222":"test-viewer"}
TELEGRAM_NOTIFY_CHATS=111,222
ENV
cat > "$fixture/bridge.json" <<'JSON'
{"token":"123:offline-bot-fixture","users":{"111":"admin","222":"test-viewer"},"agent_url":"http://127.0.0.1:8000","callback_secret":"offline-staging-callback-key-for-ci-only"}
JSON
cat > "$fixture/notify.json" <<'JSON'
{"ingress_key":"offline-staging-notification-ingress-fixture-only","bind_host":"127.0.0.1","port":8788}
JSON
chmod 0644 "$fixture/bridge.json" "$fixture/notify.json"

docker tag "$image" agentsoc-copilot-rc:local
compose --profile telegram config --quiet
compose build notification-gateway
compose up --no-build -d --wait --wait-timeout 100 backend worker notification-gateway
compose exec -T notification-gateway python - <<'PY'
import json
from pathlib import Path
from urllib.request import Request, urlopen
from integrations.notification_gateway.notify_gateway import read_config

cfg = read_config()
assert cfg["db_path"] == "/var/lib/agentsoc-rc/gateway/notification.sqlite3"
assert Path(cfg["db_path"]).exists()
assert not Path("/var/lib/agentsoc-telegram/notification.sqlite3").exists()
request = Request(
    "http://127.0.0.1:8788/notify",
    data=json.dumps({"event_id": "rc-ci:low-priority", "event": "proposal.created",
                     "case_id": "rc-ci", "priority": 7}).encode(),
    headers={"Content-Type": "application/json", "X-AgentSOC-Notify-Key": cfg["ingress_key"]},
)
with urlopen(request, timeout=5) as response:
    assert json.load(response) == {"success": True, "accepted": False, "reason": "filtered"}
with urlopen("http://127.0.0.1:8788/health", timeout=5) as response:
    assert json.load(response)["queue"] == {}
PY
compose run -T --no-deps --rm --entrypoint python telegram-poller - <<'PY'
from pathlib import Path
from integrations.telegram_poller.poller import dry_run_available, load_config, offset_path, read_offset, save_offset

cfg = load_config()
assert cfg["agent_url"] == "http://127.0.0.1:8000"
assert dry_run_available(cfg)
path = offset_path()
assert path == Path("/var/lib/agentsoc-rc/poller/next_offset")
assert not Path("/var/lib/agentsoc-rc/gateway/notification.sqlite3").exists()
save_offset(path, 10)
assert read_offset(path) == 10
PY
printf '%s\n' 'RC Compose isolation passed with a local authenticated gateway probe. No Telegram send was attempted.'
