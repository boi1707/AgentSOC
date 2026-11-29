FROM python:3.12-slim
WORKDIR /app
RUN useradd --uid 10001 --no-create-home agentsoc-rc \
    && install -d -o 10001 -g 10001 -m 0700 /var/lib/agentsoc-rc/gateway /var/lib/agentsoc-rc/poller
COPY integrations/shuffle/agentsoc_bridge.py integrations/shuffle/agentsoc_bridge.py
COPY integrations/notification_gateway/notify_gateway.py integrations/notification_gateway/notify_gateway.py
COPY integrations/telegram_poller/poller.py integrations/telegram_poller/poller.py
USER 10001:10001
