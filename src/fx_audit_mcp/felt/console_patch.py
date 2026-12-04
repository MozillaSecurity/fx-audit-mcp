#!/usr/bin/env python3
"""The decisions the audit console handler makes, as pure functions.

Split out from the handler itself so they can be tested without a Firefox
checkout. `audit_handler` imports `felt_tests` at module scope and is therefore
only importable under `mach python`; everything here is importable anywhere,
and everything here is what can actually be got wrong.

What this exists to support is in `testing/enterprise/CONSOLE_CONTRACT.md` in
the fork, under the subclassing section.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Mapping

# The console endpoint whose JSON carries prefs to the *spawned* browser. Felt
# chooses that browser's profile, so prefs cannot be written to it directly;
# this response is the only delivery path.
CONFIG_PATH = "/api/browser/config"

# ConsoleClient builds this as
# /api/browser/content-analysis-wasm/update/<version>/<buildID>/0.0.0, so match
# the stable prefix rather than the whole thing -- the version and build id
# belong to whatever browser is asking.
DLP_WASM_PREFIX = "/api/browser/content-analysis-wasm/"

# The console endpoint carrying enterprise policy to the spawned browser.
# `build_policies_response` renders a fixed menu driven by the server's
# `policy_*` toggles -- BlockAboutConfig, AccessConnector, ExtensionSettings,
# DisableSafeMode, Watermark, SignOut -- with no way to supply any other
# policy. SitePolicies and DataLossPrevention have no toggle at all, so a
# target gated on one of those is unreachable through the stock console.
POLICIES_PATH = "/api/browser/policies"

# The console endpoint carrying FxA account data, which the fork's own mock
# console does not implement at all: `ConsoleClient._paths` declares ten
# endpoints and `felt_tests.py` answers eight, 404ing this one and the DLP
# module fetch that AuditConsoleHandler also adds. The 404 makes
# `ConsoleClient.getFxAccountData()` reject, so
# `EnterpriseStorageManager.getAccountData()` catches and returns null and
# logs "Critical! We're not signed into the console?". Any target behind
# account or Sync state is unreachable until this answers.
ACCOUNT_PATH = "/api/browser/account"

# The identity the fork's own console reports. `felt_tests.py` hardcodes this
# in both places that report one -- /sso/callback and /api/browser/whoami --
# and ignores whatever address was typed into the sign-in form. Matching it
# keeps FxA describing the same user the session signed in as.
ACCOUNT_EMAIL = "nobody@mozilla.org"

# Fixed rather than random: an audit's whole output is a reproduction recipe,
# and a uid that changes per process would make two runs of the same testcase
# differ in a field findings may quote. 32 hex digits is the FxA shape.
ACCOUNT_UID = "a0b1c2d3e4f5061728394a5b6c7d8e9f"

# Env vars carrying per-run configuration to the handler. Env rather than
# constructor arguments because the handler class is handed to
# multiprocessing.Process: a fork start method would carry the values anyway,
# but forkserver and spawn re-import the class and would lose them, and a
# silently un-applied pref is the failure this whole change exists to fix.
PREFS_ENV = "FXE_AUDIT_EXTRA_PREFS"
DLP_WASM_ENV = "FXE_AUDIT_DLP_WASM"
POLICIES_ENV = "FXE_AUDIT_EXTRA_POLICIES"
ACCOUNT_ENV = "FXE_AUDIT_ACCOUNT"


def wants_config(path: str) -> bool:
    """Check whether a request targets the browser configuration endpoint.

    Args:
        path: HTTP request target, with an optional query string.

    Returns:
        True if the path matches the browser configuration endpoint.
    """
    return path.split("?", 1)[0] == CONFIG_PATH


def wants_dlp_wasm(path: str) -> bool:
    """Check whether a request targets a content-analysis WebAssembly download.

    Matching the route prefix lets the download handler accept the version
    and build identifiers Firefox appends to the request.

    Args:
        path: HTTP request target, with an optional query string.

    Returns:
        True if the path begins with the module download route.
    """
    return path.split("?", 1)[0].startswith(DLP_WASM_PREFIX)


def wants_policies(path: str) -> bool:
    """Check whether a request targets the enterprise policy endpoint.

    Args:
        path: HTTP request target, with an optional query string.

    Returns:
        True if the path matches the enterprise policy endpoint.
    """
    return path.split("?", 1)[0] == POLICIES_PATH


def wants_account(path: str) -> bool:
    """Check whether a request targets the Firefox Account endpoint.

    Args:
        path: HTTP request target, with an optional query string.

    Returns:
        True if the path matches the Firefox Account endpoint.
    """
    return path.split("?", 1)[0] == ACCOUNT_PATH


def build_account_response(raw: str | None, device_id: str | None = None) -> str:
    """Build the JSON response for a mock Firefox Account.

    The function starts with a stable identity that matches the sign-in
    fixture. Marking it verified avoids polling an endpoint the mock
    console does not serve. The default omits session tokens and scoped
    keys, so tests get account state without credentials for Sync. Caller
    overrides replace defaults and take precedence over a device ID from
    the request.

    Args:
        raw: Optional JSON object containing account field overrides.
        device_id: Device ID from the browser request to echo when no device
            override is supplied.

    Returns:
        The JSON response body.
    """
    account: dict[str, object] = {
        "uid": ACCOUNT_UID,
        "email": ACCOUNT_EMAIL,
        "verified": True,
    }
    overrides = parse_prefs_env(raw)
    account.update(overrides)
    if device_id and "device" not in overrides:
        account["device"] = {"id": device_id}
    return json.dumps(account)


def inject_extra_policies(payload: str, policies: Mapping[str, object]) -> str:
    """Merge caller policies into the console's policy response.

    Updating only the policy object lets callers test policies beyond the
    mock console's fixed set, or replace defaults, while preserving other
    response fields such as relaunch instructions.

    Args:
        payload: JSON response from the mock console.
        policies: Policy names and values to add or replace.

    Returns:
        The updated response, or the original response if the additions are
        empty or the payload has no usable policy object.
    """
    if not policies:
        return payload
    try:
        doc = json.loads(payload)
    except (ValueError, TypeError):
        return payload
    if not isinstance(doc, dict):
        return payload
    existing = doc.get("policies")
    if not isinstance(existing, dict):
        return payload
    existing.update(policies)
    return json.dumps(doc)


def inject_extra_prefs(payload: str, prefs: Mapping[str, object]) -> str:
    """Add browser preferences without replacing the console's defaults.

    The function appends only names absent from the console's preference
    list. Preserving existing entries keeps the port that
    `felt_browser_evaluator` uses to connect Marionette, Firefox's automation
    protocol, to the browser Felt launches.

    Args:
        payload: JSON configuration response from the mock console.
        prefs: Preference names and values to add.

    Returns:
        The updated response, or the original response if the additions are
        empty or the payload has no usable preference list.
    """
    if not prefs:
        return payload
    try:
        doc = json.loads(payload)
    except (ValueError, TypeError):
        return payload
    if not isinstance(doc, dict):
        return payload
    existing = doc.get("extra_prefs")
    if not isinstance(existing, list):
        return payload
    # The wire format is a list of [name, value] pairs, not an object.
    already = {e[0] for e in existing if isinstance(e, list) and e}
    for name, value in prefs.items():
        if name not in already:
            existing.append([name, value])
    return json.dumps(doc)


def parse_prefs_env(raw: str | None) -> dict[str, object]:
    """Decode mock console settings passed to a server process as JSON.

    Missing or invalid JSON, and valid JSON values other than objects,
    become empty mappings so the handler can serve its default preferences,
    policies, or account without applying overrides.

    Args:
        raw: An optional JSON object encoded as text.

    Returns:
        The decoded mapping, or an empty mapping if the value is absent,
        invalid JSON, or not an object.
    """
    if not raw:
        return {}
    try:
        doc = json.loads(raw)
    except (ValueError, TypeError):
        return {}
    return doc if isinstance(doc, dict) else {}
