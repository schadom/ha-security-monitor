"""Security Monitor for Home Assistant.

Collects access/auth events, token hygiene and outbound network connections,
exposes them over the websocket API and as entities, and bundles a sidebar
panel that renders the dashboard.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path

from homeassistant.components import frontend, panel_custom
from homeassistant.components.http import StaticPathConfig
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import Platform
from homeassistant.core import HomeAssistant
from homeassistant.helpers import config_validation as cv
from homeassistant.helpers.event import async_track_time_interval
from homeassistant.helpers.start import async_at_started
from homeassistant.helpers.typing import ConfigType
from homeassistant.loader import async_get_integration

from . import websocket_api
from .auth_monitor import AuthMonitor
from .const import (
    CONF_AIOHTTP_HOSTNAMES,
    DOMAIN,
    PANEL_ICON,
    PANEL_JS,
    PANEL_TITLE,
    PANEL_URL_PATH,
    PANEL_WEBCOMPONENT,
    STATIC_URL,
)
from .coordinator import NetworkCoordinator
from .connection_tracer import ConnectionTracer
from .repairs import async_check_issues
from .storage import HistoryStore

PLATFORMS: list[Platform] = [Platform.EVENT, Platform.SENSOR]
CONFIG_SCHEMA = cv.config_entry_only_config_schema(DOMAIN)


@dataclass
class SecurityData:
    """Runtime data stored on the config entry."""

    auth: AuthMonitor
    network: NetworkCoordinator
    tracer: ConnectionTracer
    store: HistoryStore
    # Finding ID -> {"params": params when dismissed, "dismissed_at": iso}
    dismissed: dict[str, dict] = field(default_factory=dict)


type SecurityConfigEntry = ConfigEntry[SecurityData]


async def async_setup(hass: HomeAssistant, config: ConfigType) -> bool:
    """Register things that live for the whole HA run (once, not per entry)."""
    websocket_api.async_register(hass)

    # Serve the bundled frontend: /security_monitor_static/<file>
    frontend_dir = Path(__file__).parent / "frontend"
    await hass.http.async_register_static_paths(
        [StaticPathConfig(STATIC_URL, str(frontend_dir), cache_headers=False)]
    )
    return True


async def async_setup_entry(hass: HomeAssistant, entry: SecurityConfigEntry) -> bool:
    """Set up the integration from a config entry."""
    store = HistoryStore(hass)
    restored = await store.async_load()

    auth = AuthMonitor(hass, restored.get("auth"))
    await auth.async_start()

    # Attribute outbound connections to integrations: audit hook, plus the aiohttp
    # layer only if the user turned on the advanced option
    tracer = ConnectionTracer(
        hass, restored.get("http"), aiohttp_layer=entry.options.get(CONF_AIOHTTP_HOSTNAMES, False)
    )
    tracer.start()

    network = NetworkCoordinator(hass, entry, tracer, restored.get("network"))
    entry.runtime_data = SecurityData(
        auth=auth, network=network, tracer=tracer, store=store,
        dismissed=dict(restored.get("dismissed", {})),
    )
    await network.async_config_entry_first_refresh()

    entry.async_on_unload(auth.async_stop)
    entry.async_on_unload(tracer.stop)
    # Changing the options reloads the entry, which switches the aiohttp layer on or off
    entry.async_on_unload(entry.add_update_listener(_async_options_updated))

    # Persist access log, destination history and dismissed findings every 5 min and on shutdown
    data = entry.runtime_data
    store.async_start(
        lambda: {
            "auth": auth.as_dict(),
            "network": network.as_dict(),
            "http": tracer.as_dict(),
            "dismissed": data.dismissed,
        }
    )

    # Map library packages → integrations once everything has loaded, then every 6 h
    async def _build_library_map(*_: object) -> None:
        await tracer.async_build_library_map()

    entry.async_on_unload(async_at_started(hass, _build_library_map))
    entry.async_on_unload(async_track_time_interval(hass, _build_library_map, timedelta(hours=6)))

    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)

    # Bundled dashboard: an admin-only sidebar panel backed by our web component.
    # The version in the module URL makes browsers fetch the new JS after an update.
    version = (await async_get_integration(hass, DOMAIN)).version
    await panel_custom.async_register_panel(
        hass,
        frontend_url_path=PANEL_URL_PATH,
        webcomponent_name=PANEL_WEBCOMPONENT,
        sidebar_title=PANEL_TITLE,
        sidebar_icon=PANEL_ICON,
        module_url=f"{STATIC_URL}/{PANEL_JS}?v={version}",
        require_admin=True,
        config={"entry_id": entry.entry_id},
    )

    # Surface findings (no MFA, stale tokens, ip_ban disabled…) in Settings → Repairs
    await async_check_issues(hass, entry)
    return True


async def _async_options_updated(hass: HomeAssistant, entry: SecurityConfigEntry) -> None:
    await hass.config_entries.async_reload(entry.entry_id)


async def async_unload_entry(hass: HomeAssistant, entry: SecurityConfigEntry) -> bool:
    """Unload a config entry."""
    frontend.async_remove_panel(hass, PANEL_URL_PATH)
    unloaded = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
    if unloaded:
        await entry.runtime_data.store.async_stop()
    return unloaded


async def async_remove_entry(hass: HomeAssistant, entry: SecurityConfigEntry) -> None:
    """Integration removed: delete the stored history too."""
    await HistoryStore(hass).async_remove()
