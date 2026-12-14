# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: GPL-2.0-only
"""Tests for the shared web interface session/login helpers."""
import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Iterator
from unittest.mock import Mock

import pytest

from slips_files.common import web_auth
from tests.module_factory import ModuleFactory


@pytest.fixture(autouse=True)
def clear_login_attempts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Iterator[None]:
    """
    Each test gets its own saved web password and a clean login-attempts
    table, so no test reads the real password file of this machine.
    """
    auth_path = tmp_path / "web_auth.json"
    auth_path.write_text(json.dumps({"hash": "ab" * 32}))
    monkeypatch.setattr(web_auth, "get_web_auth_path", Mock(return_value=str(auth_path)))
    monkeypatch.setattr(
        web_auth, "ensure_web_password_matches_redis_password", Mock()
    )
    web_auth._login_attempts.clear()
    yield
    web_auth._login_attempts.clear()


def test_issue_token_validates():
    token = web_auth.issue_token()

    assert web_auth.validate_token(token)


@pytest.mark.parametrize("token", [None, "not-a-real-token"])
def test_validate_token_rejects_missing_or_malformed_token(token):
    assert not web_auth.validate_token(token)


def test_validate_token_rejects_expired_token(monkeypatch):
    expiry = int(time.time()) - 10
    mac = web_auth.hmac.new(
        web_auth._get_session_signing_key(),
        str(expiry).encode(),
        web_auth.sha256,
    ).hexdigest()
    expired_token = f"{expiry}.{mac}"

    assert not web_auth.validate_token(expired_token)


def test_validate_token_rejects_tampered_signature():
    token = web_auth.issue_token()
    expiry_str, _, _ = token.partition(".")

    assert not web_auth.validate_token(f"{expiry_str}.deadbeef")


def test_session_token_is_still_valid_in_a_new_process(tmp_path: Path) -> None:
    """
    The key that signs the session comes from the saved web password, not
    from the running process. So the browser stays logged in after Slips or
    its web server restarts.
    """
    token = web_auth.issue_token()
    auth_path = tmp_path / "web_auth.json"
    script = (
        "import sys\n"
        "from unittest.mock import Mock\n"
        "from slips_files.common import web_auth\n"
        "web_auth.get_web_auth_path = Mock(return_value=sys.argv[1])\n"
        "web_auth.ensure_web_password_matches_redis_password = Mock()\n"
        "print(web_auth.validate_token(sys.argv[2]))\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", script, str(auth_path), token],
        capture_output=True,
        text=True,
        check=True,
    )

    assert result.stdout.strip() == "True"


def test_session_token_is_rejected_after_the_web_password_changes(
    tmp_path: Path,
) -> None:
    """
    A session that was opened with the old password stops working as soon
    as the saved password changes.
    """
    token = web_auth.issue_token()
    (tmp_path / "web_auth.json").write_text(
        json.dumps({"hash": "cd" * 32})
    )

    assert not web_auth.validate_token(token)


@pytest.mark.parametrize("same_credentials", [False, True])
def test_cookie_name_is_shared_only_by_installations_with_the_same_password(
    tmp_path: Path, same_credentials: bool,
) -> None:
    """
    The name of the session cookie depends on the saved password. Two Slips
    with different passwords that are opened in the same browser under the
    same hostname (two SSH forwarded ports of localhost) get different
    cookies, so logging in to one doesn't log the user out of the other.

    Parameters:
        same_credentials: the second Slips has a copy of the same password.
    """
    _factory = ModuleFactory()
    first = web_auth.get_session_cookie_name()
    other = tmp_path / "other-web-auth.json"
    other.write_text(json.dumps({"hash": ("ab" if same_credentials else "cd") * 32}))
    web_auth.get_web_auth_path.return_value = str(other)
    second = web_auth.get_session_cookie_name()
    assert (first == second) is same_credentials


@pytest.mark.parametrize(
    "case,expected",
    [
        ("own_cookie_next_to_the_cookie_of_another_slips", True),
        ("valid_cookie_under_the_old_name", True),
        ("invalid_own_cookie_and_valid_cookie_under_the_old_name", False),
        ("cookie_of_another_slips_only", False),
    ],
)
def test_request_is_logged_in_only_with_a_valid_cookie_of_this_slips(
    case: str, expected: bool,
) -> None:
    """
    A request is logged in when it has a valid session under the cookie
    name of this Slips. The old cookie name, which every Slips used before,
    is only read when the new one is missing, so sessions opened by an
    older version keep working. Cookies of another Slips are ignored.

    Parameters:
        case: the cookies that the browser sends.
        expected: whether the request is logged in.
    """
    _factory = ModuleFactory()
    token = web_auth.issue_token()
    own_cookie_name = web_auth.get_session_cookie_name()
    old_cookie_name = web_auth.SESSION_COOKIE_NAME
    cookies_of_each_case = {
        "own_cookie_next_to_the_cookie_of_another_slips": {
            own_cookie_name: token,
            old_cookie_name: "another-server-cookie",
        },
        "valid_cookie_under_the_old_name": {old_cookie_name: token},
        "invalid_own_cookie_and_valid_cookie_under_the_old_name": {
            own_cookie_name: "invalid",
            old_cookie_name: token,
        },
        "cookie_of_another_slips_only": {own_cookie_name + "foreign": token},
    }
    assert (
        web_auth.is_session_cookie_valid(cookies_of_each_case[case])
        is expected
    )


def test_request_is_not_logged_in_when_the_password_file_is_damaged(
    tmp_path: Path,
) -> None:
    """
    When the saved password file can't be parsed, no request is treated as
    logged in, also not one with a cookie that was valid before.
    """
    _factory = ModuleFactory()
    name = web_auth.get_session_cookie_name()
    token = web_auth.issue_token()
    (tmp_path / "web_auth.json").write_text("not-json")
    assert not web_auth.is_session_cookie_valid({name: token})


def test_is_locked_out_false_for_unknown_ip():
    assert not web_auth.is_locked_out("1.2.3.4")


def test_record_failed_login_locks_out_after_five_failures():
    ip = "1.2.3.4"
    for _ in range(4):
        web_auth.record_failed_login(ip)
    assert not web_auth.is_locked_out(ip)

    web_auth.record_failed_login(ip)

    assert web_auth.is_locked_out(ip)


def test_record_successful_login_clears_failed_attempts():
    ip = "1.2.3.4"
    for _ in range(5):
        web_auth.record_failed_login(ip)
    assert web_auth.is_locked_out(ip)

    web_auth.record_successful_login(ip)

    assert ip not in web_auth._login_attempts
    assert not web_auth.is_locked_out(ip)


def test_record_failed_login_evicts_oldest_entry_when_table_is_full(
    monkeypatch,
):
    monkeypatch.setattr(web_auth, "_MAX_TRACKED_IPS", 1)
    web_auth.record_failed_login("1.1.1.1")

    web_auth.record_failed_login("2.2.2.2")

    assert len(web_auth._login_attempts) == 1
    assert "2.2.2.2" in web_auth._login_attempts


def test_login_page_html_includes_error_message():
    html = web_auth.login_page_html("bad password")

    assert "bad password" in html
    assert 'action="/login"' in html


def test_login_page_html_without_error_omits_error_paragraph():
    html = web_auth.login_page_html(None, post_path="/api/login")

    assert '<p style="color:#c0392b">' not in html
    assert 'action="/api/login"' in html
