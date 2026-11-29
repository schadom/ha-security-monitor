"""Sensors so findings can drive automations (e.g. notify on failed logins)."""

from __future__ import annotations

from typing import Any

from homeassistant.components.sensor import SensorEntity, SensorStateClass
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers.device_registry import DeviceEntryType, DeviceInfo
from homeassistant.helpers.dispatcher import async_dispatcher_connect
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from . import SecurityConfigEntry
from .checks import async_run_checks, score_from_findings, split_dismissed
from .const import DOMAIN, SIGNAL_UPDATED
from .coordinator import NetworkCoordinator


def _device(entry_id: str) -> DeviceInfo:
    """One service device, so entity IDs become sensor.security_monitor_*."""
    return DeviceInfo(
        identifiers={(DOMAIN, entry_id)},
        name="Security Monitor",
        entry_type=DeviceEntryType.SERVICE,
    )


async def async_setup_entry(
    hass: HomeAssistant,
    entry: SecurityConfigEntry,
    async_add_entities: AddConfigEntryEntitiesCallback,
) -> None:
    data = entry.runtime_data
    auth_sensors: list[_AuthSensor] = [
        FailedLoginsSensor(entry),
        BannedIpsSensor(entry),
        SecurityScoreSensor(entry),
    ]
    async_add_entities([OutboundConnectionsSensor(data.network, entry.entry_id), *auth_sensors])

    # One snapshot and one check run per update for all auth sensors, not one each.
    # Updates that arrive during a refresh are folded into one follow-up run.
    state = {"running": False, "again": False}

    async def _refresh() -> None:
        if state["running"]:
            state["again"] = True
            return
        state["running"] = True
        try:
            while True:
                state["again"] = False
                snap = await data.auth.async_snapshot()
                findings = await async_run_checks(hass, snap)
                open_findings, _ = split_dismissed(findings, data.dismissed)
                for sensor in auth_sensors:
                    sensor.update_from(snap, open_findings)
                if not state["again"]:
                    break
        finally:
            state["running"] = False

    @callback
    def _schedule_refresh() -> None:
        entry.async_create_background_task(hass, _refresh(), f"{DOMAIN}_sensors")

    entry.async_on_unload(async_dispatcher_connect(hass, SIGNAL_UPDATED, _schedule_refresh))
    await _refresh()


class OutboundConnectionsSensor(CoordinatorEntity[NetworkCoordinator], SensorEntity):
    _attr_has_entity_name = True
    _attr_translation_key = "outbound_connections"
    _attr_icon = "mdi:lan-connect"
    _attr_state_class = SensorStateClass.MEASUREMENT

    def __init__(self, coordinator: NetworkCoordinator, entry_id: str) -> None:
        super().__init__(coordinator)
        self._attr_unique_id = f"{entry_id}_outbound_connections"
        self._attr_device_info = _device(entry_id)

    @property
    def native_value(self) -> int | None:
        return self.coordinator.data.outbound_count if self.coordinator.data else None

    @property
    def extra_state_attributes(self):
        if not self.coordinator.data:
            return None
        return {"top_destinations": self.coordinator.data.destinations[:10]}


class _AuthSensor(SensorEntity):
    """Updated from the access log and findings by the platform's shared refresh."""

    _attr_has_entity_name = True
    _attr_state_class = SensorStateClass.MEASUREMENT
    _attr_should_poll = False
    _key: str

    def __init__(self, entry: SecurityConfigEntry) -> None:
        self._attr_translation_key = self._key
        self._attr_unique_id = f"{entry.entry_id}_{self._key}"
        self._attr_device_info = _device(entry.entry_id)
        self._attr_native_value = 0

    @callback
    def update_from(self, snap: dict[str, Any], open_findings: list[dict[str, Any]]) -> None:
        self._set(snap, open_findings)
        if self.hass is not None:
            self.async_write_ha_state()

    def _set(self, snap: dict[str, Any], open_findings: list[dict[str, Any]]) -> None:
        raise NotImplementedError


class FailedLoginsSensor(_AuthSensor):
    _key = "failed_logins_24h"
    _attr_icon = "mdi:account-alert"

    def _set(self, snap: dict[str, Any], open_findings: list[dict[str, Any]]) -> None:
        self._attr_native_value = snap["failed_logins_24h"]


class BannedIpsSensor(_AuthSensor):
    """IP addresses Home Assistant banned in the last 24 hours."""

    _key = "banned_ips_24h"
    _attr_icon = "mdi:account-cancel"

    def _set(self, snap: dict[str, Any], open_findings: list[dict[str, Any]]) -> None:
        self._attr_native_value = snap["banned_24h"]


class SecurityScoreSensor(_AuthSensor):
    """The panel's score (0-100), so a dashboard or automation can use it.

    Dismissed findings don't count, same as in the panel. The attributes list
    the open findings, so a notification can say what lowered the score.
    """

    _key = "security_score"
    _attr_icon = "mdi:shield-check"

    def _set(self, snap: dict[str, Any], open_findings: list[dict[str, Any]]) -> None:
        self._attr_native_value = score_from_findings(open_findings)
        self._attr_extra_state_attributes = {
            "open_findings": len(open_findings),
            "findings": [
                {"id": f["id"], "severity": f["severity"], "title": f["title"]}
                for f in open_findings
            ],
        }
