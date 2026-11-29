"""An event entity, so automations can react to sign-ins and attacks from the UI."""

from __future__ import annotations

from homeassistant.components.event import EventEntity
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.dispatcher import async_dispatcher_connect
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback

from . import SecurityConfigEntry
from .auth_monitor import AuthEvent
from .const import SIGNAL_AUTH_EVENT
from .sensor import _device

# Access-log kind -> event type
EVENT_TYPES = {
    "failed_login": "failed_login",
    "banned": "ip_banned",
    "new_sign_in": "new_sign_in",
}


async def async_setup_entry(
    hass: HomeAssistant,
    entry: SecurityConfigEntry,
    async_add_entities: AddConfigEntryEntitiesCallback,
) -> None:
    async_add_entities([SecurityEventEntity(entry.entry_id)])


class SecurityEventEntity(EventEntity):
    """Fires on failed logins, IP bans and sign-ins on a new device or app.

    The event data says who and from where (user, ip, detail), so a
    notification can show it without looking anything up.
    """

    _attr_has_entity_name = True
    _attr_translation_key = "security_event"
    _attr_icon = "mdi:shield-alert-outline"
    _attr_event_types = list(EVENT_TYPES.values())

    def __init__(self, entry_id: str) -> None:
        self._attr_unique_id = f"{entry_id}_security_event"
        self._attr_device_info = _device(entry_id)

    async def async_added_to_hass(self) -> None:
        self.async_on_remove(
            async_dispatcher_connect(self.hass, SIGNAL_AUTH_EVENT, self._on_auth_event)
        )

    @callback
    def _on_auth_event(self, event: AuthEvent) -> None:
        if (event_type := EVENT_TYPES.get(event.kind)) is None:
            return
        self._trigger_event(event_type, {"ip": event.ip, "user": event.user, "detail": event.detail})
        self.async_write_ha_state()
