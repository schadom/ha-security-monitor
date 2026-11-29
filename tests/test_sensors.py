"""The score and ban sensors follow the panel, including dismissals."""

import logging

from homeassistant.core import HomeAssistant
from homeassistant.setup import async_setup_component

DOMAIN = "security_monitor"
SCORE = "sensor.security_monitor_security_score"


async def _setup(hass: HomeAssistant):
    assert await async_setup_component(hass, "http", {})
    result = await hass.config_entries.flow.async_init(DOMAIN, context={"source": "user"})
    await hass.config_entries.flow.async_configure(result["flow_id"], {})
    await hass.async_block_till_done()


async def test_score_follows_dismissals(hass: HomeAssistant, hass_ws_client, hass_admin_user):
    await _setup(hass)
    client = await hass_ws_client(hass)
    await client.send_json({"id": 1, "type": f"{DOMAIN}/overview"})
    overview = (await client.receive_json())["result"]
    assert hass.states.get(SCORE).state == str(overview["score"])

    # This checkout is itself a custom integration, so that finding is always there
    finding = next(f for f in overview["findings"] if f["id"] == "custom_components")
    await client.send_json({"id": 2, "type": f"{DOMAIN}/dismiss_finding", "finding_id": finding["id"]})
    assert (await client.receive_json())["success"]
    await hass.async_block_till_done()

    state = hass.states.get(SCORE)
    assert int(state.state) == overview["score"] + 3  # a low finding weighs 3
    assert "custom_components" not in {f["id"] for f in state.attributes["findings"]}


async def test_bursts_of_events_end_in_the_right_counts(hass: HomeAssistant):
    await _setup(hass)
    ban = logging.getLogger("homeassistant.components.http.ban")
    for i in range(5):
        ban.warning("Login attempt or request with invalid authentication from 203.0.113.%s (203.0.113.%s). Requested URL: '/auth/login_flow'. (x)", i, i)
    ban.warning("Banned IP %s for too many login attempts", "203.0.113.1")
    ban.warning("Banned IP %s for too many login attempts", "203.0.113.2")
    await hass.async_block_till_done()
    await hass.async_block_till_done()
    assert hass.states.get("sensor.security_monitor_failed_logins_24h").state == "5"
    assert hass.states.get("sensor.security_monitor_banned_ips_24h").state == "2"
