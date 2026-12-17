# SPDX-FileCopyrightText: 2021 Sebastian Garcia
# <sebastian.garcia@agents.fel.cvut.cz> SPDX-License-Identifier: GPL-2.0-only
"""
Minimal session/login support shared by
(webinterface/app.py's Flask app, and modules/web_interface/server.py's
raw BaseHTTPRequestHandler). Gates access behind the same password used
for redis (see redis_auth.py) - one secret for a single local analyst to
remember.

This is deliberately not a full user-accounts system: slips is a
single-user tool, so one shared password behind a signed session cookie
that stays valid for a year is the right amount of protection.
"""

from collections.abc import Mapping
import hmac
import json
import time
from hashlib import sha256
from html import escape
from typing import Dict, Optional, Tuple

from slips_files.core.database.redis_db.redis_auth import (
    ensure_web_password_matches_redis_password,
    get_redis_auth_conf_path,
    get_web_auth_path,
)

SESSION_COOKIE_NAME = "slips_session"
SESSION_TTL_SECONDS = 365 * 24 * 60 * 60

# ip -> (consecutive failed attempts, unlock-at epoch)
_login_attempts: Dict[str, Tuple[int, float]] = {}
_MAX_TRACKED_IPS = 1000


def _get_session_signing_key() -> bytes:
    """
    Returns the key that signs the session tokens.

    It is made from the web password hash stored in web_auth.json, so all
    the web servers of this slips installation use the same key, and a
    login is still valid after slips restarts. Setting the web password
    again changes the key, which logs everybody out.

    Raises ValueError if the stored hash is not 32 bytes long.

    Returns:
        The 32 bytes of the key.
    """
    ensure_web_password_matches_redis_password()
    with open(get_web_auth_path(), "r") as auth_file:
        password_hash = bytes.fromhex(json.load(auth_file)["hash"])
    if len(password_hash) != 32:
        raise ValueError("Invalid web password hash")
    return sha256(b"Slips web session v2\0" + password_hash).digest()


def issue_token() -> str:
    """returns a new signed, time-limited session token"""
    expiry = int(time.time()) + SESSION_TTL_SECONDS
    mac = hmac.new(
        _get_session_signing_key(), str(expiry).encode(), sha256
    ).hexdigest()
    return f"{expiry}.{mac}"


def validate_token(token: Optional[str]) -> bool:
    """checks a session token's signature and expiry"""
    if not token or "." not in token:
        return False
    expiry_str, _, mac = token.partition(".")
    try:
        expiry = int(expiry_str)
    except ValueError:
        return False
    if time.time() > expiry:
        return False
    try:
        signing_key = _get_session_signing_key()
    except (OSError, RuntimeError, ValueError, KeyError, TypeError):
        # without a readable password hash no token can be checked
        return False
    expected = hmac.new(signing_key, expiry_str.encode(), sha256).hexdigest()
    return hmac.compare_digest(mac, expected)


def get_session_cookie_name() -> str:
    """
    Returns the name of the session cookie of this slips installation.

    Browsers share the cookies of a host between all its ports. So the
    name ends with a few characters made from the signing key, and two
    slips installations opened on the same host (e.g. localhost) don't
    overwrite each other's login.

    Returns:
        "slips_session_" followed by 16 hex characters. They change when
        the web password is set again.
    """
    key_fingerprint = sha256(_get_session_signing_key()).hexdigest()[:16]
    return f"{SESSION_COOKIE_NAME}_{key_fingerprint}"


def is_session_cookie_valid(cookies: Mapping[str, str]) -> bool:
    """
    Returns True if the browser sent a valid session cookie of this slips
    installation.

    The cookie named by get_session_cookie_name() is the one that counts when
    it was sent. Only when it is missing, the old "slips_session" cookie
    is checked, so whoever logged in before slips was updated stays
    logged in.

    Parameters:
        cookies: the cookies sent by the browser, name -> value.

    Returns:
        True if the session is valid. False also when the web password
        file can't be read.
    """
    try:
        cookie_name = get_session_cookie_name()
    except (OSError, RuntimeError, ValueError, KeyError, TypeError):
        return False
    if cookie_name in cookies:
        return validate_token(cookies[cookie_name])
    return validate_token(cookies.get(SESSION_COOKIE_NAME))


def is_locked_out(client_ip: str) -> bool:
    """True if this ip has failed enough logins recently to be throttled"""
    attempts, unlock_at = _login_attempts.get(client_ip, (0, 0.0))
    return time.time() < unlock_at


def record_failed_login(client_ip: str) -> None:
    """
    exponential backoff after repeated failures: 5th+ failure locks the ip
    out for (failures - 4) * 2 seconds.
    """
    if len(_login_attempts) >= _MAX_TRACKED_IPS:
        # evict an arbitrary (oldest-inserted) entry to bound memory use
        _login_attempts.pop(next(iter(_login_attempts)), None)

    attempts, _ = _login_attempts.get(client_ip, (0, 0.0))
    attempts += 1
    unlock_at = 0.0
    if attempts >= 5:
        unlock_at = time.time() + (attempts - 4) * 2
    _login_attempts[client_ip] = (attempts, unlock_at)


def record_successful_login(client_ip: str) -> None:
    _login_attempts.pop(client_ip, None)


def _password_hint() -> str:
    """
    Returns:
        The hint shown on the login page. It names the file that has the
        redis password, which is also the web password by default.
    """
    path = get_redis_auth_conf_path()
    return f"Check {path} for the Redis password."


def login_page_html(error: Optional[str], post_path: str = "/login") -> str:
    """one minimal, self-contained login form shared by both dashboards"""
    error_html = (
        f'<p class="login-error" role="alert">{error}</p>' if error else ""
    )
    return f"""<!doctype html>
<html lang="en"><head><title>Slips - sign in</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="icon" href="/slips-logo.png?v=4" type="image/png" sizes="512x512">
<style>
:root {{
  color-scheme: light dark;
  --bg: #f4f5f7;
  --surface: #ffffff;
  --line: #e1e4e9;
  --text: #14171c;
  --muted: #555d6b;
  --accent: #1f55d0;
  --on-accent: #ffffff;
  --danger: #8e1b2e;
}}
@media (prefers-color-scheme: dark) {{
  :root {{
    --bg: #0d1015;
    --surface: #151920;
    --line: #29303a;
    --text: #e6e9ee;
    --muted: #a2aab7;
    --accent: #86a8ff;
    --on-accent: #0d1015;
    --danger: #ff8c9c;
  }}
}}
* {{ box-sizing: border-box; }}
body {{ font: 14px/1.45 "IBM Plex Sans", ui-sans-serif, system-ui, -apple-system,
        BlinkMacSystemFont, "Segoe UI", sans-serif; display:grid;
        place-items:center; min-height:100vh; margin:0; padding:24px 16px;
        background:var(--bg); color:var(--text); }}
form {{ display:flex; flex-direction:column; gap:20px; width:100%;
        max-width:400px; padding:36px 32px; border:1px solid var(--line);
        border-radius:16px; background:var(--surface); }}
.login-brand {{ display:flex; align-items:center; gap:12px; }}
.login-logo {{ width:40px; height:40px; object-fit:contain; }}
.login-name {{ font-size:20px; font-weight:600; }}
h1 {{ margin:0; font-size:18px; font-weight:600; }}
.password-hint {{ margin:4px 0 0; color:var(--muted); overflow-wrap:anywhere; }}
.login-error {{ margin:0; color:var(--danger); }}
label {{ display:flex; flex-direction:column; gap:6px; font-size:13px;
         font-weight:500; }}
input {{ min-height:44px; width:100%; padding:0 12px; border:1px solid var(--line);
         border-radius:8px; background:var(--surface); color:var(--text);
         font:inherit; }}
input:focus-visible, button:focus-visible {{ outline:2px solid var(--accent);
         outline-offset:2px; }}
button {{ min-height:44px; width:100%; border:1px solid var(--accent);
          border-radius:8px; background:var(--accent); color:var(--on-accent);
          font:inherit; font-weight:600; cursor:pointer; }}
button:hover {{ opacity:.9; }}
</style></head>
<body>
<form method="post" action="{post_path}">
<div class="login-brand">
<img class="login-logo" src="/slips-logo.png?v=4" alt="">
<span class="login-name">Slips</span>
</div>
<div>
<h1>Sign in</h1>
<p class="password-hint">{escape(_password_hint())}</p>
</div>
{error_html}
<label>Password
<input type="password" name="password" autocomplete="current-password"
 autofocus required>
</label>
<button type="submit">Sign in</button>
</form>
</body></html>"""
