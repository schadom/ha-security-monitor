"""The event entity fires on failed logins, bans and new sign-ins."""

import logging

from homeassistant.core import HomeAssistant
from homeassistant.setup import async_setup_component

DOMAIN = "security_monitor"
EVENT = "event.security_monitor_security_event"


async def _setup(hass: HomeAssistant):
    assert await async_setup_component(hass, "http", {})
    result = await hass.config_entries.flow.async_init(DOMAIN, context={"source": "user"})
    await hass.config_entries.flow.async_configure(result["flow_id"], {})
    await hass.async_block_till_done()
    return hass.config_entries.async_entries(DOMAIN)[0]


async def test_failed_login_and_ban_fire_events(hass: HomeAssistant):
    await _setup(hass)
    state = hass.states.get(EVENT)
    assert state.attributes["event_types"] == ["failed_login", "ip_banned", "new_sign_in"]

    ban = logging.getLogger("homeassistant.components.http.ban")
    ban.warning("Login attempt or request with invalid authentication from 203.0.113.47 (203.0.113.47). Requested URL: '/auth/login_flow'. (curl/8.0)")
    await hass.async_block_till_done()
    await hass.async_block_till_done()
    state = hass.states.get(EVENT)
    assert state.attributes["event_type"] == "failed_login"
    assert state.attributes["ip"] == "203.0.113.47"

    ban.warning("Banned IP %s for too many login attempts", "203.0.113.47")
    await hass.async_block_till_done()
    await hass.async_block_till_done()
    assert hass.states.get(EVENT).attributes["event_type"] == "ip_banned"


async def test_new_token_is_a_new_sign_in(hass: HomeAssistant, hass_admin_user):
    entry = await _setup(hass)
    auth = entry.runtime_data.auth

    # Tokens that existed at start are not reported
    await auth.async_poll_token_usage()
    assert not [e for e in auth.events if e.kind == "new_sign_in"]
    before = hass.states.get(EVENT).state

    token = await hass.auth.async_create_refresh_token(hass_admin_user, "https://phone.example/")
    hass.auth.async_create_access_token(token, "198.51.100.7")
    await auth.async_poll_token_usage()
    await hass.async_block_till_done()

    signs = [e for e in auth.events if e.kind == "new_sign_in"]
    assert len(signs) == 1 and signs[0].ip == "198.51.100.7" and signs[0].user == hass_admin_user.name
    # The sign-in itself is not logged a second time as "token used"
    assert not [e for e in auth.events if e.kind == "token_used"]
    state = hass.states.get(EVENT)
    assert state.state != before
    assert state.attributes["event_type"] == "new_sign_in"
    assert state.attributes["user"] == hass_admin_user.name

    # Reported once only
    await auth.async_poll_token_usage()
    assert len([e for e in auth.events if e.kind == "new_sign_in"]) == 1
