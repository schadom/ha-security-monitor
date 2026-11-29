"""Configuration hygiene checks → findings with a severity."""

from __future__ import annotations

import ipaddress
from typing import Any

from homeassistant.core import HomeAssistant
from homeassistant.loader import async_get_custom_components

SEVERITY_WEIGHT = {"high": 20, "medium": 8, "low": 3}

# Every finding `key`; the panel has a translated title and detail for each
FINDING_KEYS = frozenset({
    "no_mfa",
    "service_account",
    "service_account_admin",
    "service_account_admin_local",
    "stale_tokens",
    "ip_ban_disabled",
    "external_http",
    "login_burst",
    "custom_components",
    "proxy_trusts_everyone",
    "proxy_trusts_internet",
    "proxy_ip_logged",
})

# Trusting a private network wider than this lets every device in it fake its IP
_WIDE_PRIVATE_PREFIX = {4: 16, 6: 48}


def _finding(
    fid: str,
    severity: str,
    title: str,
    detail: str,
    key: str,
    params: dict[str, Any] | None = None,
    *,
    dismissible: bool = True,
) -> dict[str, Any]:
    """A finding. `key` and `params` let the panel show it in the user's language;
    `title` and `detail` are the English fallback."""
    return {
        "id": fid,
        "severity": severity,
        "title": title,
        "detail": detail,
        "key": key,
        "params": params or {},
        "dismissible": dismissible,
    }


def _user_finding(user: dict[str, Any]) -> dict[str, Any] | None:
    """MFA finding for one user, or None when MFA wouldn't help.

    Service accounts (only long-lived tokens) never log in interactively, so
    "enable TOTP" is the wrong advice: the risk is their password login.
    """
    if not user["is_active"] or user["mfa_enabled"] or not user["mfa_applies"]:
        return None
    name = user["name"]
    if user["service_account"] and user["is_admin"]:
        key = "service_account_admin_local" if user["local_only"] else "service_account_admin"
        detail = "Remove admin rights if the tool using it doesn't need them"
        detail += "." if user["local_only"] else ", and make it local-only."
        return _finding(f"service_account_{user['id']}", "medium",
                        f"Admin service account {name} can log in with a password", detail,
                        key, {"user": name})
    if user["service_account"]:
        return _finding(f"service_account_{user['id']}", "low",
                        f"Service account {name} can log in with a password",
                        "It only uses long-lived tokens. Make it local-only or set a long random password.",
                        "service_account", {"user": name})
    return _finding(f"no_mfa_{user['id']}", "high" if user["is_admin"] else "medium",
                    f"{name} has no MFA", "Enable TOTP under the user's profile → Security.",
                    "no_mfa", {"user": name})


def is_dismissed(finding: dict[str, Any], dismissed: dict[str, dict[str, Any]]) -> bool:
    """A dismissal covers the finding as it was when dismissed.

    It lapses when the finding changes: another user name, or a higher count
    (e.g. one more stale token or custom integration than before).
    """
    entry = dismissed.get(finding["id"])
    if entry is None or not finding["dismissible"]:
        return False
    before = entry.get("params", {})
    for name, value in finding["params"].items():
        if name == "count":
            if value > before.get("count", value - 1):
                return False
        elif before.get(name) != value:
            return False
    return True


def split_dismissed(
    findings: list[dict[str, Any]], dismissed: dict[str, dict[str, Any]]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """(open findings, dismissed findings)."""
    open_, hidden = [], []
    for f in findings:
        (hidden if is_dismissed(f, dismissed) else open_).append(f)
    return open_, hidden


def _ip_ban_enabled(hass: HomeAssistant) -> bool | None:
    """True/False if detectable, None if the internal API moved."""
    try:
        from homeassistant.components.http.ban import KEY_BAN_MANAGER  # noqa: PLC0415

        return hass.http.app.get(KEY_BAN_MANAGER) is not None
    except (ImportError, AttributeError):
        return None


def _trusted_proxies(hass: HomeAssistant) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """The `http: trusted_proxies` networks, or [] if none (or the API moved)."""
    try:
        return list(hass.http.trusted_proxies or [])
    except AttributeError:
        return []


def _is_public(net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    """Whether a network contains addresses on the internet."""
    return net.is_global or net.network_address.is_global


def proxy_findings(
    trusted: list[ipaddress.IPv4Network | ipaddress.IPv6Network], auth: dict[str, Any]
) -> list[dict[str, Any]]:
    """Reverse proxy setup (Cloudflare Tunnel, NGINX, Traefik…) that undermines IP bans.

    Home Assistant takes the client IP from the X-Forwarded-For header only when
    the request comes from a trusted proxy. Trust too much, and anyone can send a
    fake IP. Proxy without the header, and every visitor gets the proxy's IP, so a
    ban would lock everybody out.
    """
    findings: list[dict[str, Any]] = []
    if not trusted:
        return findings

    nets = ", ".join(str(n) for n in trusted)
    if any(n.prefixlen == 0 for n in trusted):
        findings.append(
            _finding("proxy_trusts_everyone", "high", "Every address is a trusted proxy",
                     "http: trusted_proxies contains 0.0.0.0/0 or ::/0, so anyone can fake their IP "
                     "and IP bans don't stop them. List only your proxy's address.",
                     "proxy_trusts_everyone", {"networks": nets})
        )
    else:
        wide = [n for n in trusted
                if _is_public(n) or n.prefixlen < _WIDE_PRIVATE_PREFIX[n.version]]
        if wide:
            names = ", ".join(str(n) for n in wide)
            findings.append(
                _finding("proxy_trusts_internet", "medium" if any(map(_is_public, wide)) else "low",
                         f"Wide trusted proxy range: {names}",
                         "Every device in it can fake its IP towards Home Assistant. "
                         "Narrow http: trusted_proxies down to your proxy's address.",
                         "proxy_trusts_internet", {"networks": names})
            )

    # Logins and failed logins that carry a proxy's IP instead of the visitor's
    def from_proxy(ip: str | None) -> bool:
        try:
            addr = ipaddress.ip_address(ip or "")
        except ValueError:
            return False
        return any(addr in n for n in trusted)

    seen = sorted({e["ip"] for e in auth.get("events", [])
                   if e["kind"] in ("failed_login", "banned") and from_proxy(e["ip"])})
    if seen:
        findings.append(
            _finding("proxy_ip_logged", "medium", f"Failed logins come from your proxy ({', '.join(seen)})",
                     "Home Assistant sees the proxy instead of the visitor, so a ban would lock "
                     "everyone out. Make the proxy send X-Forwarded-For and set "
                     "http: use_x_forwarded_for: true.",
                     "proxy_ip_logged", {"ips": ", ".join(seen)})
        )
    return findings


async def async_run_checks(hass: HomeAssistant, auth: dict[str, Any]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []

    for user in auth["users"]:
        if (finding := _user_finding(user)) is not None:
            findings.append(finding)

    stale = [t for t in auth["tokens"] if t["stale"]]
    if stale:
        findings.append(
            _finding("stale_tokens", "medium", f"{len(stale)} unused long-lived token(s)",
                     "Long-lived tokens not used in 90 days. Revoke the ones you don't need.",
                     "stale_tokens", {"count": len(stale)})
        )

    if _ip_ban_enabled(hass) is False:
        findings.append(
            _finding("ip_ban_disabled", "high", "IP banning is off",
                     "Set http: ip_ban_enabled: true and login_attempts_threshold.",
                     "ip_ban_disabled")
        )

    if (url := hass.config.external_url) and url.startswith("http://"):
        findings.append(
            _finding("external_http", "high", "External URL is plain HTTP",
                     "Remote access without TLS exposes credentials and tokens.",
                     "external_http")
        )

    if auth["failed_logins_24h"] >= 10:
        findings.append(
            _finding("login_burst", "medium", f"{auth['failed_logins_24h']} failed logins in 24h",
                     "Check the access log for repeated source IPs.",
                     "login_burst", {"count": auth["failed_logins_24h"]},
                     dismissible=False)  # clears by itself; a dismissal would hide future bursts
        )

    findings.extend(proxy_findings(_trusted_proxies(hass), auth))

    custom = await async_get_custom_components(hass)
    if custom:
        findings.append(
            _finding("custom_components", "low", f"{len(custom)} custom integrations installed",
                     "Custom code runs with full access to Home Assistant. Keep it updated.",
                     "custom_components", {"count": len(custom)})
        )

    return findings


def score_from_findings(findings: list[dict[str, Any]]) -> int:
    return max(0, 100 - sum(SEVERITY_WEIGHT[f["severity"]] for f in findings))
