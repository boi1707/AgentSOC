"""Disposable browser-test server. No seeded outcomes and no external integrations."""

import os
import re
import subprocess
import sys
import tempfile
from dataclasses import replace
from json import dumps
from pathlib import Path
from unittest.mock import patch


def memory_completion(url, *, json, **_):
    import httpx

    messages = json["messages"]
    current = messages[-1]["content"]
    previous = "\n".join(m["content"] for m in messages[1:-1] if m["role"] == "user")
    marker = re.search(r"\bSOC-MEMORY-2911-X7\b", previous)
    value = (
        marker[0] if marker else "Đã ghi nhớ." if "SOC-MEMORY-2911-X7" in current else "No memory fixture."
    )
    return httpx.Response(
        200,
        request=httpx.Request("POST", url),
        json={"choices": [{"message": {"content": dumps({"reply": value})}}]},
    )


def main():
    with tempfile.TemporaryDirectory(prefix="agentsoc-browser-") as folder:
        os.environ.update(
            PYTHON_DOTENV_DISABLED="1",
            THEHIVE_URL="",
            THEHIVE_KEY="",
            SHUFFLE_HOOK="",
            SHUFFLE_CALLBACK_SECRET="",
            TELEGRAM_USERS="{}",
            TELEGRAM_NOTIFY_CHATS="",
            VT_KEY="",
            INGEST_KEY="e2e-ingest-fixture-not-a-live-secret",
            APPROVE_KEY="e2e-review-fixture-not-a-live-secret",
            ADMIN_USERNAME="admin",
            ADMIN_PASSWORD="",
            DEMO_MODE="1",
            DEMO_DB=str(Path(folder) / "demo.db"),
            LLM_MODE="mock",
            RESPONSE_MODE="dry-run",
            TG_TOKEN="",
            TG_CHAT="",
            EMBEDDED_WORKER="0",
            POLL_SECONDS="0.05",
            SESSION_COOKIE_SECURE="0",
        )
        import uvicorn

        from src import assistant, copilot
        from src.api.main import create_app

        def converse(question, history, settings):
            return assistant.converse(
                question, history, replace(settings, llm_mode="live"), post=memory_completion
            )

        worker = subprocess.Popen([sys.executable, "-m", "src.worker"])
        try:
            with patch.object(copilot, "converse", converse):
                uvicorn.run(create_app(worker=False), host="127.0.0.1", port=8765, access_log=False)
        finally:
            worker.terminate()
            worker.wait(timeout=10)


if __name__ == "__main__":
    main()
