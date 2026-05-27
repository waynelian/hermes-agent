#!/usr/bin/env python3
"""URL reputation tool backed by the Google Safe Browsing API (v4).

Threat model — complements, does not replace, ``tools/url_safety.py``
--------------------------------------------------------------------
``tools/url_safety.py`` is a **network-layer SSRF gate**: it blocks the agent
from reaching *internal* resources (cloud-metadata endpoints, localhost,
private IP ranges). It says nothing about whether a public URL is malicious.

This tool is the **reputation layer**: it asks Google Safe Browsing whether a
public URL is known malware, social-engineering/phishing, or unwanted
software. The two are orthogonal — a healthy fetch path runs both (SSRF gate
first, reputation check second).

Authentication
--------------
Registers only when ``GOOGLE_SAFE_BROWSING_KEY`` is set (``~/.hermes/.env`` or
the process environment / Railway dashboard variable). Without the key the
tool is simply not offered — it never silently returns a fake "looks safe",
which would be worse than no check at all. Get a key (free tier 10k
lookups/day) at:
https://console.cloud.google.com/apis/library/safebrowsing.googleapis.com

Per-URL verdicts
----------------
Each URL comes back as ``safe`` / ``DANGEROUS`` / ``unchecked``. ``unchecked``
means the API call itself failed (transient error) — distinct from ``safe``.
Callers should fail cautious on ``unchecked`` rather than treating it as safe.
"""

from __future__ import annotations

import json
import logging
import os
from urllib.parse import urlparse

import requests

from tools.registry import registry, tool_error

logger = logging.getLogger(__name__)

SAFE_BROWSING_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
DEFAULT_TIMEOUT_SECONDS = 15
THREAT_TYPES = [
    "MALWARE",
    "SOCIAL_ENGINEERING",
    "UNWANTED_SOFTWARE",
    "POTENTIALLY_HARMFUL_APPLICATION",
]


# ---------------------------------------------------------------------------
# Credential gate
# ---------------------------------------------------------------------------

def _get_api_key() -> str:
    return os.environ.get("GOOGLE_SAFE_BROWSING_KEY", "").strip()


def check_url_reputation_requirements() -> bool:
    """Return True when a Safe Browsing API key is configured.

    Gates registration so the tool is offered only when it can actually
    perform a real reputation check (fail-loud: no key → no tool, never a
    silent fake verdict).
    """
    return bool(_get_api_key())


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _extract_domain(url: str) -> str:
    try:
        return urlparse(url).hostname or ""
    except Exception:
        return ""


def _check_safe_browsing(urls: list[str], api_key: str) -> dict:
    """Query Safe Browsing for a batch of URLs.

    Returns ``{url: {"safe": bool|None, "threats": [...], "error": str|None}}``.
    ``safe`` is ``None`` when the lookup itself failed (transient API/network
    error) so callers can distinguish "couldn't check" from "checked, clean".
    """
    threat_entries = [{"url": u} for u in urls]
    body = {
        "client": {"clientId": "hermes-agent", "clientVersion": "1.0.0"},
        "threatInfo": {
            "threatTypes": THREAT_TYPES,
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": threat_entries,
        },
    }
    try:
        resp = requests.post(
            SAFE_BROWSING_URL,
            params={"key": api_key},
            json=body,
            headers={"Content-Type": "application/json"},
            timeout=DEFAULT_TIMEOUT_SECONDS,
        )
        resp.raise_for_status()
        result = resp.json()
    except Exception as e:
        logger.warning("Safe Browsing lookup failed: %s", e)
        return {u: {"safe": None, "threats": [], "error": str(e)} for u in urls}

    threat_map: dict[str, list[str]] = {}
    for match in result.get("matches", []) or []:
        matched_url = match.get("threat", {}).get("url", "")
        threat_map.setdefault(matched_url, []).append(
            match.get("threatType", "UNKNOWN")
        )

    return {
        u: {
            "safe": u not in threat_map,
            "threats": threat_map.get(u, []),
            "error": None,
        }
        for u in urls
    }


# ---------------------------------------------------------------------------
# Tool implementation
# ---------------------------------------------------------------------------

def url_reputation_tool(urls: list[str]) -> str:
    cleaned = [str(u).strip() for u in (urls or []) if str(u).strip()]
    if not cleaned:
        return tool_error("urls is required: pass one or more URLs to check")

    api_key = _get_api_key()
    if not api_key:
        # Unreachable in normal operation (check_fn gates registration), but
        # guards the case where the key is unset between registration and call.
        return tool_error(
            "GOOGLE_SAFE_BROWSING_KEY is not set; cannot check URL reputation"
        )

    verdicts = _check_safe_browsing(cleaned, api_key)
    results = []
    for url in cleaned:
        v = verdicts.get(url, {"safe": None, "threats": [], "error": "missing"})
        if v["safe"] is False:
            status = "DANGEROUS"
        elif v["safe"] is None:
            status = "unchecked"
        else:
            status = "safe"
        results.append({
            "url": url,
            "domain": _extract_domain(url),
            "status": status,
            "safe": v["safe"],
            "threats": v["threats"],
            "error": v.get("error"),
        })

    return json.dumps(
        {
            "success": True,
            "tool": "url_reputation",
            "provider": "google_safe_browsing",
            "checked": len(results),
            "results": results,
            "any_dangerous": any(r["status"] == "DANGEROUS" for r in results),
            "any_unchecked": any(r["status"] == "unchecked" for r in results),
        },
        ensure_ascii=False,
    )


URL_REPUTATION_SCHEMA = {
    "name": "url_reputation",
    "description": (
        "Check whether one or more public URLs are known to be malicious "
        "(malware, phishing/social-engineering, or unwanted software) using "
        "Google Safe Browsing. Use this BEFORE fetching or following an "
        "untrusted or unfamiliar link — it is a reputation check, separate "
        "from the built-in SSRF/private-network guard. Each URL returns "
        "safe / DANGEROUS / unchecked; treat 'unchecked' (lookup failed) as "
        "not-yet-verified, not as safe. Available when GOOGLE_SAFE_BROWSING_KEY "
        "is configured."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "urls": {
                "type": "array",
                "items": {"type": "string"},
                "description": "One or more absolute URLs to check (e.g. https://example.com/page).",
            },
        },
        "required": ["urls"],
    },
}


def _handle_url_reputation(args, **kw):
    return url_reputation_tool(urls=args.get("urls"))


registry.register(
    name="url_reputation",
    toolset="security",
    schema=URL_REPUTATION_SCHEMA,
    handler=_handle_url_reputation,
    check_fn=check_url_reputation_requirements,
    requires_env=["GOOGLE_SAFE_BROWSING_KEY"],
    emoji="🛡️",
    max_result_size_chars=20_000,
)
