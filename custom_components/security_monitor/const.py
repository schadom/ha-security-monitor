"""Constants for the Security Monitor integration."""

from __future__ import annotations

from datetime import timedelta
from typing import Final

DOMAIN: Final = "security_monitor"

# Frontend panel
PANEL_URL_PATH: Final = "security-monitor"
PANEL_TITLE: Final = "Security Monitor"
PANEL_ICON: Final = "mdi:shield-lock-outline"
PANEL_WEBCOMPONENT: Final = "security-monitor-panel"
STATIC_URL: Final = f"/{DOMAIN}_static"
PANEL_JS: Final = "security-monitor-panel.js"

# Collection
NETWORK_SCAN_INTERVAL: Final = timedelta(seconds=30)
AUTH_EVENT_BUFFER: Final = 500  # max auth events kept in memory
STALE_TOKEN_DAYS: Final = 90

# Options
# Wrap aiohttp's private methods to record exact hostnames of HTTP requests.
# Advanced and off by default: it affects the HTTP requests of every integration.
CONF_AIOHTTP_HOSTNAMES: Final = "aiohttp_hostnames"

# Logger that HA's http ban middleware writes failed-login warnings to
BAN_LOGGER: Final = "homeassistant.components.http.ban"

# Websocket command types
WS_OVERVIEW: Final = f"{DOMAIN}/overview"
WS_AUTH_LOG: Final = f"{DOMAIN}/auth_log"
WS_CONNECTIONS: Final = f"{DOMAIN}/connections"
WS_SUBSCRIBE: Final = f"{DOMAIN}/subscribe"
WS_RUN_CHECKS: Final = f"{DOMAIN}/run_checks"
WS_DISMISS_FINDING: Final = f"{DOMAIN}/dismiss_finding"
WS_RESTORE_FINDING: Final = f"{DOMAIN}/restore_finding"

# Dispatcher signal fired whenever new auth events or scan results arrive
SIGNAL_UPDATED: Final = f"{DOMAIN}_updated"
# Dispatcher signal with one new access-log entry, for the event entity
SIGNAL_AUTH_EVENT: Final = f"{DOMAIN}_auth_event"
